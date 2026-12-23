# Test files

| File | What | Source | Licence |
| --- | --- | --- | --- |
| `mlab-ALTIMET02.brd` | Test_Link BRD boardview | MLAB ALTIMET02, https://github.com/mlab-modules/ALTIMET02 (`doc/gen/ALTIMET02.brd` @ 86c25ce2cb19) | GPL-3.0 |
| `mlab-ALTIMET02-schematic.pdf` | PDF schematic of the same board | same repo, `doc/gen/ALTIMET02-schematic.pdf` | GPL-3.0 |
| `plugins/upload_guard.wasm`, `plugins/upload-guard.toml` | Example server plugin (refuses executables, notes empty submissions, adds a search word) | FreeBV `plugins/examples/upload-guard`, built by `scripts/build-plugins.sh` | MIT OR Apache-2.0 |
| `plugins/hostile_server.wasm` | Misbehaving server plugin (spins, hoards memory, floods storage) | FreeBV `plugins/tests/hostile-server` | MIT OR Apache-2.0 |
| `plugins/ai_rules.wasm`, `plugins/ai-rules.toml` | Example server plugin with AI hooks (reward rules, refuses questions with e-mail addresses) | FreeBV `plugins/examples/ai-rules` | MIT OR Apache-2.0 |
| `plugins/hostile_server_ai.wasm` | Misbehaving AI hooks (never answers, gives every credit) | FreeBV `plugins/tests/hostile-server-ai` | MIT OR Apache-2.0 |
| `plugins/hello.wasm`, `plugins/hello.toml` | Example app plugin, used as a required plugin | FreeBV `plugins/examples/hello` | MIT OR Apache-2.0 |

Rebuild the plugins from the FreeBV commit `freebv-plugin-host` is pinned
to: `sh scripts/build-plugins.sh` there, then copy from `target/plugins/`.
