import { generateVerificationToken } from "@convex-dev/auth";
import { secrets } from "convex/values";

const code = generateVerificationToken(secrets.tokenHex(16));
