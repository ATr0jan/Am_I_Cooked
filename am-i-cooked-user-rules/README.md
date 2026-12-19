# am-i-cooked-user-rules

Local rules written or installed by the user.

Place local rules in the Git-ignored `rules/` subdirectory, or set `AIC_USER_RULES` to a separate local rules directory. The engine MUST display their source, trust status and revision in every result.

## Rules

- User rules MUST use a distinct namespace from community rules.
- User rules MUST pass structural and semantic validation before execution.
- User rules MUST be disabled by default if they request unsupported or unsafe capabilities.
- User rules MUST NOT be copied into approved community releases automatically.
- A user rule may enter the community collection only through the normal review process.
