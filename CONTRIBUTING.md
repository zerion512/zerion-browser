# Contributing

1. Run `npm run test:rust` and ensure all tests pass.
2. Run `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings`.
3. Keep all backend commands protected with `assert_shell_caller`.
4. Keep UI copy natural, concise, and localized in all supported languages.
