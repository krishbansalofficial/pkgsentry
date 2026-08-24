"""Fine-tune UniXcoder (125M) on install scripts + entry files. Fits an 8 GB laptop GPU:
fp16 autocast, batch 8, gradient accumulation 4 (effective 32), max length 512. Resumable: a checkpoint
(model, optimizer, scheduler, scaler, step, RNG) is written every `save_every` optimizer steps and
training picks up from the latest one.
"""

import json
import math
import random
from pathlib import Path

import numpy as np
import torch
from torch.utils.data import DataLoader, Dataset

BASE = "microsoft/unixcoder-base"
MAX_LEN = 512


class TextDS(Dataset):
    def __init__(self, texts: list[str], labels: list[int] | None, tok):
        self.enc = tok([t or "<empty>" for t in texts], truncation=True, max_length=MAX_LEN)
        self.labels = labels

    def __len__(self) -> int:
        return len(self.enc["input_ids"])

    def __getitem__(self, i: int) -> dict:
        d = {"input_ids": self.enc["input_ids"][i], "attention_mask": self.enc["attention_mask"][i]}
        if self.labels is not None:
            d["labels"] = self.labels[i]
        return d


def _collate(tok):
    def f(batch):
        labels = [b.pop("labels") for b in batch] if "labels" in batch[0] else None
        out = tok.pad(batch, return_tensors="pt")
        if labels is not None:
            out["labels"] = torch.tensor(labels)
        return out

    return f


def train(
    texts: list[str],
    labels: list[int],
    out_dir: Path,
    epochs: int = 2,
    bs: int = 8,
    accum: int = 4,
    lr: float = 2e-5,
    save_every: int = 100,
    seed: int = 0,
    log=print,
):
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        get_linear_schedule_with_warmup,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    final = out_dir / "final"
    if (final / "config.json").exists():
        log(f"encoder: reusing finished model in {final}")
        return final
    torch.manual_seed(seed)
    random.seed(seed)
    np.random.seed(seed)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    tok = AutoTokenizer.from_pretrained(BASE)
    model = AutoModelForSequenceClassification.from_pretrained(BASE, num_labels=2).to(dev)
    ds = TextDS(texts, labels, tok)
    g = torch.Generator().manual_seed(seed)
    dl = DataLoader(ds, batch_size=bs, shuffle=True, collate_fn=_collate(tok), generator=g)
    steps_per_epoch = math.ceil(len(dl) / accum)
    total = steps_per_epoch * epochs
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * total), total)
    scaler = torch.amp.GradScaler(enabled=dev == "cuda")
    step = 0
    ckpt = out_dir / "checkpoint.pt"
    if ckpt.exists():
        state = torch.load(ckpt, map_location=dev, weights_only=True)
        model.load_state_dict(state["model"])
        opt.load_state_dict(state["opt"])
        sched.load_state_dict(state["sched"])
        scaler.load_state_dict(state["scaler"])
        step = state["step"]
        torch.set_rng_state(state["rng"])
        log(f"encoder: resumed at step {step}/{total}")
    # class balance via loss weights
    pos = sum(labels) / len(labels)
    loss_fn = torch.nn.CrossEntropyLoss(weight=torch.tensor([0.5 / (1 - pos), 0.5 / pos], device=dev))
    model.train()
    done_batches = step * accum
    b = 0
    for _epoch in range(epochs):
        for batch in dl:
            b += 1
            if b <= done_batches:
                continue  # fast-forward to the resume point
            batch = {k: v.to(dev) for k, v in batch.items()}
            with torch.autocast(device_type=dev, dtype=torch.float16, enabled=dev == "cuda"):
                logits = model(input_ids=batch["input_ids"], attention_mask=batch["attention_mask"]).logits
                loss = loss_fn(logits.float(), batch["labels"]) / accum
            scaler.scale(loss).backward()
            if b % accum == 0:
                scaler.unscale_(opt)
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler.step(opt)
                scaler.update()
                opt.zero_grad(set_to_none=True)
                sched.step()
                step += 1
                if step % 20 == 0:
                    log(f"encoder: step {step}/{total} loss {loss.item() * accum:.4f}")
                if step % save_every == 0:
                    torch.save(
                        {
                            "model": model.state_dict(),
                            "opt": opt.state_dict(),
                            "sched": sched.state_dict(),
                            "scaler": scaler.state_dict(),
                            "step": step,
                            "rng": torch.get_rng_state(),
                        },
                        ckpt,
                    )
    model.save_pretrained(final)
    tok.save_pretrained(final)
    ckpt.unlink(missing_ok=True)
    (out_dir / "train_meta.json").write_text(
        json.dumps({"steps": step, "n": len(texts), "epochs": epochs, "bs": bs, "accum": accum, "lr": lr})
    )
    return final


@torch.no_grad()
def predict(model_dir: Path, texts: list[str], bs: int = 32) -> np.ndarray:
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    dev = "cuda" if torch.cuda.is_available() else "cpu"
    tok = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir).to(dev).eval()
    dl = DataLoader(TextDS(texts, None, tok), batch_size=bs, collate_fn=_collate(tok))
    out = []
    for batch in dl:
        batch = {k: v.to(dev) for k, v in batch.items()}
        with torch.autocast(device_type=dev, dtype=torch.float16, enabled=dev == "cuda"):
            logits = model(**batch).logits.float()
        out.append(torch.softmax(logits, -1)[:, 1].cpu().numpy())
    del model  # free host + GPU memory between calls (eval runs several predicts back to back)
    if dev == "cuda":
        torch.cuda.empty_cache()
    return np.concatenate(out) if out else np.array([])


def export_onnx(model_dir: Path, dest: Path) -> None:
    """Export to ONNX (opset 17, dynamic batch/sequence) + tokenizer.json for CPU serving."""
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    model = AutoModelForSequenceClassification.from_pretrained(model_dir).eval().float()
    tok = AutoTokenizer.from_pretrained(model_dir)
    dest.mkdir(parents=True, exist_ok=True)
    ex = tok(["const x = require('child_process');"], return_tensors="pt", padding=True)
    torch.onnx.export(
        model,
        (ex["input_ids"], ex["attention_mask"]),
        str(dest / "encoder.onnx"),
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={"input_ids": {0: "b", 1: "s"}, "attention_mask": {0: "b", 1: "s"}, "logits": {0: "b"}},
        opset_version=17,
        dynamo=False,
    )
    tok.backend_tokenizer.save(str(dest / "tokenizer.json"))
