# Regression fixture: pnpm v6 + classic yarn.lock, both pinning the
# vulnerable 0.0.96. The lockfile scanners used to miss these formats
# entirely (pnpm writes the scoped name without a trailing '@'; a yarn
# selector's version part is a range like "^0.0.96"), which made a
# pnpm/yarn-only project look clean and exit 0.