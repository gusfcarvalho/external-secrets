# Template sandbox guest module

`go generate` (run by `make generate`) builds `guest.wasm` here from `../guest`
for `GOOS=wasip1 GOARCH=wasm`. The controller embeds it. It is not committed;
this README keeps the `//go:embed wasm` pattern valid before it is built.
