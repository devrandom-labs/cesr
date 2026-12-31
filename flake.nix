{
  description = "cesr — CESR + KERI primitives for Rust (workspace of per-responsibility crates)";
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    utils.url = "github:numtide/flake-utils";
    crane.url = "github:ipetkov/crane";
    fenix = {
      url = "github:nix-community/fenix";
      inputs = {
        nixpkgs.follows = "nixpkgs";
      };
    };
    advisory-db = {
      url = "github:rustsec/advisory-db";
      flake = false;
    };
  };
  outputs =
    {
      nixpkgs,
      utils,
      crane,
      fenix,
      advisory-db,
      ...
    }:
    utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};

        # Pinned STABLE toolchain read from rust-toolchain.toml (nexus pattern).
        # sha256 hashes the channel manifest (platform-independent) — reused
        # from nexus since cesr pins the SAME 1.95.0 channel.
        rustToolchain = fenix.packages.${system}.fromToolchainFile {
          file = ./rust-toolchain.toml;
          sha256 = "sha256-gh/xTkxKHL4eiRXzWv8KP7vfjSk61Iq48x47BEDFgfk=";
        };
        craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;

        # Label workspace derivations with the substrate crate's version; the
        # virtual root has no version and workspace members release independently.
        version = (builtins.fromTOML (builtins.readFile ./crates/cesr/Cargo.toml)).package.version;

        # Crane's `cleanCargoSource` keeps only `.rs`/`.toml`/`Cargo.lock`, which
        # would strip the keripy differential corpus under `tests/corpus/keripy/**`
        # (`.jsonl`) and the keripy-signed wire fixtures under `tests/fixtures/**`
        # (`.cesr`), the independent review's numeric fixture, and the signed
        # IPEX offer under `benches/fixtures/`. The harnesses and benchmark
        # embed those via `include_str!`/`include_bytes!`
        # at compile time, so they MUST reach the sandbox — keep everything crane
        # keeps PLUS the corpus and fixture directories below.
        src = pkgs.lib.cleanSourceWith {
          src = ./.;
          name = "cesr-source";
          filter =
            path: type:
            (craneLib.filterCargoSources path type)
            || (pkgs.lib.hasSuffix "/scripts/check_feature_matrix.py" (toString path))
            || (pkgs.lib.hasInfix "/tests/corpus/" (toString path))
            || (pkgs.lib.hasInfix "/tests/fixtures/" (toString path))
            || (pkgs.lib.hasInfix "/benches/fixtures/" (toString path))
            || (pkgs.lib.hasSuffix "/tests/review_numeric.jsonl" (toString path));
        };

        # Source for the isolated `fuzz/` workspace check. Crane's default
        # `cleanCargoSource` keeps only `.rs`/`.toml`/`Cargo.lock`, which would
        # strip the committed corpus seed files under `fuzz/tests/__fuzz__/**`
        # (they have no extension). bolero's DefaultEngine replays those seeds,
        # so they MUST reach the sandbox. This filter keeps everything crane
        # would keep PLUS any file living under a `__fuzz__` corpus directory.
        fuzzSrc = pkgs.lib.cleanSourceWith {
          src = ./.;
          name = "cesr-fuzz-source";
          filter =
            path: type:
            (craneLib.filterCargoSources path type) || (pkgs.lib.hasInfix "/tests/__fuzz__/" (toString path));
        };

        # The fuzz workspace has its OWN Cargo.lock (bolero + cesr path dep).
        # Vendor it separately so the check builds offline/hermetically without
        # touching the root crate's vendored deps.
        fuzzCargoArtifacts = craneLib.vendorCargoDeps { cargoLock = ./fuzz/Cargo.lock; };

        commonArgs = {
          inherit src version;
          strictDeps = true;
          buildInputs = with pkgs; [ openssl ];
          nativeBuildInputs = with pkgs; [
            cmake
            pkg-config
          ];
          cargoExtraArgs = "--all-features";
          # Checks consume the shared dependency cache; none consumes another
          # check's compiled artifacts, so avoid archiving a copy for each one.
          doInstallCargoArtifacts = false;
        };
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;

        # Repo-hygiene gate: a tiny sandboxed derivation that runs one linter and
        # succeeds (touch $out) only if it does. Keeps the nine non-cargo checks
        # below small. Each was verified green before being wired — never gate on
        # a linter you haven't watched pass, and prove each tripwire's failure
        # mode by planting a violation before trusting it.
        lintCheck =
          name: nativeBuildInputs: script:
          pkgs.runCommandLocal name { inherit nativeBuildInputs; } ''
            ${script}
            touch $out
          '';
      in
      with pkgs;
      {
        checks = {
          # ---- Rust / cargo (via crane) ----
          cesr-clippy = craneLib.cargoClippy (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoClippyExtraArgs = "--workspace --all-targets -- --deny warnings";
            }
          );
          cesr-doc = craneLib.cargoDoc (commonArgs // { inherit cargoArtifacts; });
          cesr-fmt = craneLib.cargoFmt { inherit src version; };
          cesr-toml-fmt = craneLib.taploFmt {
            inherit version;
            src = pkgs.lib.sources.sourceFilesBySuffices src [ ".toml" ];
          };
          cesr-lock-sync = lintCheck "cesr-lock-sync" [ python3 ] ''
            python3 ${./scripts/check_lock_consistency.py} ${src}
          '';
          cesr-parity-report = lintCheck "cesr-parity-report" [ python3 ] ''
            cd ${./.}
            PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/keripy-sync
          '';
          # Keep cargo-audit aligned with the triaged ignore list in deny.toml:
          # - RUSTSEC-2026-0620: curve25519-dalek AVX-512 backend bug (unused on stable 1.95)
          # - RUSTSEC-2026-0387: crypto-bigint 0.5.5 via RustCrypto p256/k256 0.13
          cesr-audit = craneLib.cargoAudit {
            inherit src version advisory-db;
            cargoAuditExtraArgs = "--ignore RUSTSEC-2026-0620 --ignore RUSTSEC-2026-0387";
          };
          cesr-deny = craneLib.cargoDeny { inherit src version; };
          cesr-nextest = craneLib.cargoNextest (
            commonArgs
            // {
              inherit cargoArtifacts;
              CARGO_PROFILE = "";
              partitions = 1;
              partitionType = "count";
            }
          );
          # The all-features run covers every runnable example; the sealed
          # run builds keri-events without `test-utils`, where the
          # `compile_fail,E0599` doctests prove `new_unchecked` is absent.
          cesr-doctest = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              pnameSuffix = "-doctest";
              buildPhaseCargoCommand = ''
                cargo test --offline --doc --workspace --all-features
                cargo test --offline --doc -p keri-events --no-default-features --features std
              '';
              installPhase = "mkdir -p $out";
            }
          );

          # Public README commands are executable examples, not merely
          # all-target compile fixtures. Keep the run in the vendored Nix
          # environment so no local toolchain/proc-macro cache is required.
          cesr-examples = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              pnameSuffix = "-examples";
              buildPhaseCargoCommand = ''
                cargo run --offline -p cesr-rs --example encode_primitive
                cargo run --offline -p cesr-rs --example keypair_sign_verify --features crypto
                cargo run --offline -p cesr-stream --example parse_stream
                cargo run --offline -p keri-codec --example incept_aid
                cargo run --offline -p keri-codec --example multisig_threshold_icp
                cargo run --offline -p keri-codec --example kel_chain
                cargo run --offline -p keri-codec --example delegated_inception
                cargo run --offline -p keri-rs --example direct_mode --features wire
              '';
              installPhase = "mkdir -p $out";
            }
          );

          cesr-wasm = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              nativeBuildInputs = commonArgs.nativeBuildInputs ++ [ python3 ];
              pnameSuffix = "-wasm";
              buildPhaseCargoCommand = ''
                cargo build -p cesr-rs --target wasm32-unknown-unknown \
                  --no-default-features --features alloc,core,b64,crypto
                cargo build -p cesr-stream --target wasm32-unknown-unknown \
                  --no-default-features --features alloc
                cargo build -p keri-events --target wasm32-unknown-unknown \
                  --no-default-features --features alloc
                cargo build -p keri-codec --target wasm32-unknown-unknown \
                  --no-default-features --features alloc
                cargo build -p keri-rs --target wasm32-unknown-unknown \
                  --no-default-features
                # The flagship direct-mode example IS the "KERI without a
                # database" claim: it must also compile for wasm (default
                # features on — std compiles on wasm32-unknown-unknown; the
                # --lib line above proves no_std separately).
                cargo build -p keri-rs --example direct_mode --features wire \
                  --target wasm32-unknown-unknown
                python3 scripts/check_feature_matrix.py --target wasm32-unknown-unknown
              '';
            }
          );
          cesr-nostd = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              nativeBuildInputs = commonArgs.nativeBuildInputs ++ [ python3 ];
              pnameSuffix = "-nostd";
              buildPhaseCargoCommand = ''
                cargo build -p cesr-rs --no-default-features --features alloc,core,b64
                cargo build -p cesr-stream --no-default-features --features alloc
                cargo build -p keri-events --no-default-features --features alloc
                cargo build -p keri-codec --no-default-features --features alloc
                cargo build -p keri-rs --no-default-features
                python3 scripts/check_feature_matrix.py
              '';
            }
          );

          # Deterministic corpus-replay + bounded-random fuzz gate. Runs the
          # bolero `check!` targets in the isolated `fuzz/` workspace via plain
          # `cargo test` on the pinned STABLE toolchain (bolero's DefaultEngine
          # needs no nightly; sanitizers — which do — live in a separate
          # scheduled GitHub workflow). The source carries both the parent crate
          # (so the `cesr = { path = ".." }` dep compiles) and `fuzz/` with its
          # committed corpus seeds; `fuzzCargoArtifacts` vendors the fuzz
          # workspace's own Cargo.lock so the build is fully offline/hermetic.
          cesr-fuzz-replay = craneLib.mkCargoDerivation (
            commonArgs
            // {
              src = fuzzSrc;
              cargoVendorDir = fuzzCargoArtifacts;
              cargoArtifacts = null;
              pnameSuffix = "-fuzz-replay";
              # bolero discovers corpus relative to CARGO_MANIFEST_DIR; run from
              # the fuzz workspace root so `tests/__fuzz__/**` resolves.
              buildPhaseCargoCommand = ''
                (cd fuzz && cargo test --locked --no-fail-fast)
              '';
            }
          );

          # ---- Repo hygiene (non-cargo) ----
          # GitHub Actions workflows — the check the pre-commit hook advertises.
          # shellcheck on PATH lets actionlint also vet inline `run:` scripts.
          cesr-actionlint = lintCheck "cesr-actionlint" [
            actionlint
            shellcheck
          ] "actionlint -color ${./.github/workflows}/*.yml";

          # All other YAML (Dependabot, issue-template config) — actionlint only
          # covers workflows, so this catches the rest (duplicate keys, indent).
          cesr-yaml = lintCheck "cesr-yaml" [
            yamllint
          ] "yamllint -c ${./.yamllint.yml} ${./.github} ${./.yamllint.yml}";

          # The git hooks are bash — shellcheck them so a broken hook can't land.
          cesr-shellcheck = lintCheck "cesr-shellcheck" [ shellcheck ] "shellcheck ${./.githooks}/*";

          # Nix formatting + dead-code, so the flake holds itself to the same bar
          # it holds the Rust to. (statix is in the dev shell for local linting;
          # it isn't gated because its single-file check is unreliable sandboxed.)
          cesr-deadnix = lintCheck "cesr-deadnix" [ deadnix ] "deadnix --fail ${./flake.nix}";
          cesr-nixfmt = lintCheck "cesr-nixfmt" [ nixfmt ] "nixfmt --check ${./flake.nix}";

          # Spell-check prose + identifiers (domain terms allowlisted in
          # _typos.toml; opaque test-vector files excluded).
          cesr-typos = lintCheck "cesr-typos" [ typos ] "typos --config ${./_typos.toml} ${./.}";

          # keri may consume cesr's PUBLIC API only. The compiler already forbids reaching
          # non-pub items across the crate boundary; the ONLY back-door is enabling cesr's
          # internal-exposing features. Fail if crates/keri/Cargo.toml mentions either.
          cesr-keri-boundary = lintCheck "cesr-keri-boundary" [ ripgrep ] ''
            # keri-rs consumes PUBLIC API only. No dependency may enable an
            # internal-exposing feature (`internals` or `test-utils`) on ANY
            # crate — cesr or keri-events. Strip comment lines first (the
            # prohibition is spelled out in a comment), then match the feature
            # tokens whether bare (`"internals"`) or path-qualified
            # (`"keri-events/internals"`).
            if rg -v '^[[:space:]]*#' ${./crates/keri/Cargo.toml} | rg -n -e 'internals' -e 'test-utils'; then
              echo "keri/Cargo.toml must not enable internals/test-utils on any dependency"
              exit 1
            fi
          '';

          # Spine tripwire #1 (spec 2026-07-17-spine-design §5 phase 7): the
          # version-string wire grammar (PPPPVVKKKK) has exactly ONE owner —
          # crates/cesr/src/core/version.rs. Phases 1–6 unified three drifting copies
          # into it; a second implementation anywhere re-opens that drift. The
          # gawk pass skips comment lines and #[cfg(test)]-gated items (a gated
          # one-line `mod x;` is skipped; a gated block is the conventional
          # trailing test module, so the rest of the file is ignored), then
          # trips on the grammar's distinct tokens: protocol/version literals,
          # the doc-grammar name, kind/protocol byte-string comparisons, and
          # redefinitions of the version-string length constant.
          cesr-version-owner = lintCheck "cesr-version-owner" [ ripgrep gawk ] ''
            files=$(rg --files -g '*.rs' ${./crates/cesr/src} ${./crates/cesr-stream/src} ${./crates/keri-events/src} ${./crates/keri-codec/src} ${./crates/keri/src} | rg -v '/core/version\.rs$')
            gawk '
              FNR == 1 { state = 0; skip = 0 }
              skip { next }
              state == 1 && /^[[:space:]]*#\[/ { next }
              state == 1 && /;[[:space:]]*$/ { state = 0; next }
              state == 1 { skip = 1; state = 0; next }
              /^[[:space:]]*#\[cfg\(test\)/ { state = 1; next }
              /^[[:space:]]*\/\// { next }
              /KERI10|ACDC10|PPPPVVKKKK|b"KERI"|b"ACDC"|b"JSON"|b"CBOR"|b"MGPK"|const (VERSION_STRING_LEN|VS_LEN)/ {
                printf "%s:%d: %s\n", FILENAME, FNR, $0
                bad = 1
              }
              END { exit bad }
            ' $files || {
              echo "version-string grammar found outside its single owner crates/cesr/src/core/version.rs"
              echo "(parse/render version strings via cesr::core::version, never a local copy)"
              exit 1
            }
          '';

          # Spine tripwire #2 (spec 2026-07-17-spine-design §5 phase 7): free
          # `pub fn` counts per module may only go DOWN — the spine phases
          # moved behavior from loose functions onto owning types, and this
          # ratchet keeps it there. Counting rule and per-module budgets live
          # in free-fn-budget.toml (taplo-gated); the gate recounts with the
          # same column-0 regex and fails on any module over budget.
          cesr-fn-ratchet = lintCheck "cesr-fn-ratchet" [ gawk ] ''
            budget_file=${./free-fn-budget.toml}
            fail=0

            count_fns() {
              gawk '/^pub(\(crate\)|\(super\))? fn / { n++ } END { print n + 0 }' \
                $(find "$1" -name '*.rs')
            }
            budget_of() {
              gawk -v key="$1" -F' = ' '$1 == key { print $2; found = 1 } END { exit !found }' \
                "$budget_file"
            }
            check_module() {
              local actual budget
              actual=$(count_fns "$2")
              budget=$(budget_of "$1")
              if [ "$actual" -gt "$budget" ]; then
                echo "fn-ratchet: $1 has $actual free pub fns, budget is $budget —" \
                  "put the behavior on a type instead of adding a free function"
                fail=1
              elif [ "$actual" -lt "$budget" ]; then
                echo "fn-ratchet: $1 dropped to $actual free pub fns (budget $budget) —" \
                  "lower its budget in free-fn-budget.toml to $actual (never raise one)"
              fi
            }

            for m in b64 core crypto; do
              check_module "$m" ${./crates/cesr/src}/"$m"
            done
            check_module cesr-stream ${./crates/cesr-stream/src}
            check_module keri-events ${./crates/keri-events/src}
            check_module keri-codec ${./crates/keri-codec/src}
            check_module keri-rs ${./crates/keri/src}

            [ "$fail" -eq 0 ]
          '';
        };

        # `nix fmt` formats the flake with the same tool the gate checks.
        formatter = nixfmt;

        # On-demand coverage report (issue #30 tail), NOT a gating check —
        # coverage instrumentation recompiles the whole crate, too slow for the
        # per-push gate (see `checks` above). `nix build .#coverage -L` writes a
        # browsable HTML report to `./result/html/index.html`.
        #
        # Wired via crane's `cargoLlvmCov` (mirrors devrandom/bombay's
        # `packages.coverage`), using the version-matched `llvm-cov`/
        # `llvm-profdata` from the `llvm-tools-preview` toolchain component
        # already pinned in rust-toolchain.toml. `commonArgs.cargoExtraArgs`
        # already carries `--all-features`; on the virtual workspace root that
        # covers every member (`cesr-rs`, `keri-codec`, `keri-rs`, and the
        # crates the #192 split adds), so no explicit `--workspace` is needed.
        # crane appends `cargoLlvmCovExtraArgs` to that same invocation, so
        # repeating `--all-features` here would pass the flag twice and fail cargo.
        packages =
          let
            covLlvm = craneLib.cargoLlvmCov (
              commonArgs
              // {
                cargoArtifacts = null;
                nativeBuildInputs = commonArgs.nativeBuildInputs ++ [ cargo-nextest ];
                cargoLlvmCovCommand = "nextest";
                cargoLlvmCovExtraArgs = "--html --output-dir $out";
              }
            );
          in
          {
            coverage-llvm = covLlvm;
            coverage = covLlvm;
          };

        devShells.default = craneLib.devShell {
          inputsFrom = [ ];
          inherit (commonArgs) buildInputs nativeBuildInputs;
          # Point git at the tracked hooks, then greet with the same figlet +
          # lolcat + cowsay banner nexus uses — one shared dev-shell ritual.
          shellHook = ''
            git config core.hooksPath .githooks
            figlet -f doom "Cesr" | lolcat -a -d 2
            cowsay -f dragon-and-cow "Welcome to the Cesr dev environment on ${system}!" | lolcat
          '';
          packages = [
            # Rust toolchain extras
            fenix.packages.${system}.rust-analyzer
            just
            bacon
            cargo-edit
            cargo-expand
            cargo-nextest
            cargo-llvm-cov
            cargo-mutants
            cargo-machete
            cargo-outdated
            cargo-semver-checks
            cargo-hack
            cargo-audit
            cargo-deny
            taplo
            # CI / lint parity with `nix flake check`
            actionlint
            shellcheck
            yamllint
            typos
            # statix 0.5.8 (this nixpkgs rev) fails its own insta snapshot
            # tests during build; skip them — the binary itself is fine and
            # statix is dev-shell-only (not part of `nix flake check`).
            (statix.overrideAttrs (_: {
              doCheck = false;
            }))
            deadnix
            nixfmt
            # Supply-chain / commit signing
            gnupg
            # General dev ergonomics
            git
            gh
            jq
            yq-go
            ripgrep
            fd
            tree
            cloc
            tmux
            # Banner glamour (nexus parity)
            figlet
            lolcat
            cowsay
          ];
        };
      }
    );
}
