import NextAuth from "next-auth";
import GitHub from "next-auth/providers/github";

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [GitHub],
  callbacks: {
    jwt({ token, profile }) {
      if (profile && "login" in profile) token.login = profile.login as string;
      return token;
    },
    session({ session, token }) {
      const login = (token.login as string | undefined) ?? null;
      const admins = (process.env.ADMIN_USERS ?? "")
        .toLowerCase()
        .split(",")
        .map((s) => s.trim());
      return { ...session, user: { ...session.user, login, isAdmin: !!login && admins.includes(login.toLowerCase()) } };
    },
  },
});

export type SessionUser = { login: string | null; email?: string | null; name?: string | null; isAdmin: boolean };

export async function currentUser(): Promise<SessionUser | null> {
  const s = await auth();
  const u = s?.user as SessionUser | undefined;
  return u?.login ? u : null;
}
