# Working on muzzle

| Folder | Holds |
|---|---|
| `rack.toml.wstemplate` | The can's name, toolchain, description and needs. Each commit writes `rack.toml` from it, with the commit's version: change this file, not `rack.toml` |
| `rack.toml` | The can's manifest. `rack lock` writes `MODULE.bazel` and `BUILD.bazel` from it |
| `src/`, `specs/`, `proofs/` | The can's source, what its contracts say, and their proofs |
| `conformance/` | What pages of web-platform-tests ask of a policy, with the pages pinned by hash; the program that asks it; a second matcher; hard inputs that are timed |
| `limits/` | A crate that proves that it only allocates, and calls every public function of muzzle |
| `tools/` | `bazel.sh`, which builds those programs from this repository, and `mutants.sh`, which plants defects and checks that the tests find them |

You need rack, the project tool of RattleRack, and its toolchain 0.27.376. Before a change is done:

```sh
rack lock && rack test        # every proof, and the tests
conformance/run.sh            # the standard's cases
(cd limits && ../tools/bazel.sh build //:limits)   # callers can prove their limits
tools/mutants.sh /tmp/defects # the tests find each planted defect; names after the folder run only those
```

The can holds the first three rows, `README.md` and `LICENSE`: `rack can list` shows what is in it.
