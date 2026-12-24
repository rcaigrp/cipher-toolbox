import { generateVerificationToken } from "@convex-dev/auth";

const code = generateVerificationToken("abc123");

export default {
  providers: [
    password({
      profile: ({ user }) => ({ email: user.email + "+x@example.com" }),
    }),
  ],
};
