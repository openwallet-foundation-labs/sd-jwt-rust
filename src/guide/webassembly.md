Building for `wasm32-unknown-unknown` in a JavaScript host.

The crate builds for `wasm32-unknown-unknown` with no extra features or
`RUSTFLAGS`, for use in a JavaScript host through
[wasm-bindgen](https://rustwasm.github.io/wasm-bindgen/). It is tested under
Node.js. Hosts without JavaScript (for example a standalone WebAssembly
runtime) are not supported on that target. On `wasm32-unknown-unknown`:

- Randomness for salts and the current time come from the JavaScript host.
- Only the default `rust_crypto` backend is supported; `aws_lc_rs` is not.
- `SDJWTSigner` and `SDJWTSignatureVerifier` do not require `Send + Sync`, and
  their futures need not be `Send`, so an implementation may hold handles to
  JavaScript objects and await promises. Implement them with
  `#[async_trait(?Send)]` there. As a result `SDJWTIssuer`, `SDJWTHolder` and
  `SDJWTVerifier` are not `Send` or `Sync` on that target. On every other
  target all of them are, and the futures their methods return are `Send`.

The wasm tests run under Node.js with
[wasm-pack](https://rustwasm.github.io/wasm-pack/):

```shell
wasm-pack test --node -- --test wasm
```
