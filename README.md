# agent-creds

**v1.0.2 · macOS 14+**

An AI-first secret store. Agents can save, request, and *use* credentials over
MCP — but **an agent never sees a stored secret**. Every release is a human
ceremony (Touch ID), and what an agent gets back is a short-lived handle, not
the credential.

```
agent ──MCP──▶ agentcredsd ──Touch ID──▶ you
                    │
                    ├─▶ egress proxy   real credential attached at send time
                    ├─▶ env injection  child process only
```

## Why it works this way

An agent can be prompt-injected by anything it reads, so it is treated as an
untrusted client. Connecting to the MCP server grants the ability to *ask* and
nothing more:

1. **Approval never passes through the agent.** The Touch ID prompt is the
   daemon's own UI, so a hijacked agent cannot capture, replay, or fake it.
2. **The agent never holds the value.** It gets an opaque `acred_*` handle; the
   daemon attaches the real credential at egress, injects it into a child
   process.
3. **Allowed hosts are mandatory, and empty means deny.** A secret carries the
   hosts it may be used against. There is deliberately no allow-all.
4. **Everything is scrubbed and logged.** Injected values are redacted from
   responses (byte-level, so binary bodies are covered), and every approval,
   denial, and release lands in an append-only audit log.

## Install

**Paste this to your agent** and it will do the whole setup:

```text
Install agent-creds on my Mac so you can use my credentials without ever seeing them.

1. brew install ardabotai/tap/agent-creds
   (no Homebrew? git clone https://github.com/ardabotai/agent-creds.git && cd agent-creds && ./install.sh)
2. brew services start agent-creds
3. agentcreds setup
4. agentcreds doctor — show me the output and fix anything it flags.

Then tell me which credentials I should add, and from now on use agent-creds
whenever you need one instead of asking me to paste it into the chat.
```

`agentcreds setup` detects your agent hosts, registers the MCP server with each,
and installs the skill that teaches them when to reach for the vault.
`agentcreds doctor` verifies every piece and tells you how to fix what's missing.

<details>
<summary>Doing it yourself</summary>

Requires macOS 14+ and a Swift 5.9+ toolchain (Xcode 15+ or Command Line Tools).

```sh
git clone https://github.com/ardabotai/agent-creds.git
cd agent-creds
./install.sh          # build, install to ~/.local/bin, register the login agent
agentcreds setup      # register MCP + install the agent skill
agentcreds identity --email you@example.com
agentcreds add github/token --host api.github.com
agentcreds doctor
```

`./uninstall.sh` removes the binaries and login agent, leaving the vault intact.
</details>

## iPhone and iPad companion

The native [companion app](ios/README.md) manages the Mac vault over a paired,
end-to-end encrypted relay connection across networks and opens linked approval
requests. The Mac stays online; no router port forwarding is needed. It includes
a synthetic demo, QR pairing, Face ID/passcode confirmation, vault policy editing,
and activity. The QR pairing flow can enroll the iPhone as an independent vault
owner: confirm trust once on the Mac, then use Face ID or the phone passcode for
approvals and vault changes without another Mac prompt. Trusted relay pairing
survives restarts. See [iOS setup](ios/README.md), [relay deployment](relay/README.md),
and the planned [paid hosted vault](docs/product-tiers.md).

## Works with

`agentcreds setup` auto-detects and configures whichever of these you have:

| Agent | MCP registration | Behavior guidance |
|---|---|---|
| Claude Code | `claude mcp add -s user` | Skill, installed automatically |
| Codex | `~/.codex/config.toml` | `agentcreds skill >> ~/.codex/AGENTS.md` |
| opencode | `~/.config/opencode/opencode.json` | `agentcreds skill >> AGENTS.md` |
| Cursor | `~/.cursor/mcp.json` | Tool descriptions |

Any other MCP-capable agent works too — register
`agentcreds mcp --client <name>` as a stdio server. Run `agentcreds skill` to
print the guidance in Markdown and drop it wherever your host reads
instructions.

## What an agent can do

| Tool | What happens |
|---|---|
| `list_secrets` | Names and kinds only — never values |
| `save_secret` | Stores a secret (Touch ID); requires `allowed_hosts` |
| `request_secret` | Touch ID → returns a short-lived proxy handle |
| `begin_signup` | Touch ID → signs the user up with a **generated** password |
| `capture_secret` | Opens a secure paste window for a secret not yet in the vault |
| Browser sign-in | Manual entry using the browser’s password manager; CDP fill is disabled |

## Agent surfaces

Every surface has a path where the value flows daemon → destination, never
through the agent:

| Surface | Mechanism |
|---|---|
| HTTP APIs (any client, incl. `curl`) | egress proxy handle + placeholder DSL |
| CLI tools (`gh`, `aws`, …) | `agentcreds run --with <secret> -- <cmd>` |
| Browser sign-in | User signs in manually; no agent-directed CDP secret release |
| Signup anywhere | `begin_signup` + generated passwords |

## The egress proxy and the placeholder DSL

Handles are used against a local rewriting gateway (not a CONNECT proxy — TLS
would hide request bodies from it):

```
METHOD http://127.0.0.1:9977/p/<host>/<path>
Authorization: Bearer acred_...
```

The daemon enforces expiry and the host allowlist, re-checks every redirect hop
against that allowlist, substitutes placeholders, attaches the credential using
the secret's own injection scheme (`bearer`, a custom header like `X-Api-Key`,
or `basic`), forwards over HTTPS, and scrubs injected values from the response.

| Placeholder | Substituted with |
|---|---|
| `{{acred:password.generate}}` | Generated password (stable within the grant; signup grants only) |
| `{{acred:password.generate:tag}}` | A second, independent generated password |
| `{{acred:password.confirm}}` | Same value again, for confirm fields |
| `{{acred:email}}` / `{{acred:username}}` | The configured identity |

On a successful signup response the generated password is saved to the vault as
`<service>/password` — and only marked saved once that write is durable, so a
failure retries rather than losing the only copy of a live account password.

## Secure intake

Secrets enter the vault without ever transiting an agent's context:

- **`capture_secret`** opens a window with a secure password field. Apple
  Passwords AutoFill works in it directly (system Touch ID gate); users on other
  managers copy-paste into the same field.
- **`agentcreds add`** takes it on the CLI with hidden input.

## Command reference

```sh
agentcreds mcp --client <name>              # MCP stdio shim (used by agent hosts)
agentcreds add <name> --host <host> …       # store a secret (--host required)
   [--kind opaque|oauthRefresh|awsRoot|githubApp]
   [--header X-Api-Key [--header-prefix "token "]] [--basic-user <user>]
agentcreds ls                               # list names and kinds
agentcreds rm <name>
agentcreds identity [--email …] [--username …]
agentcreds audit [--limit N]                # approval / release history
agentcreds run --with <name>[:ENV_VAR] … -- <cmd> [args…]
```

## Passkey-protected vaults

By default the vault key lives in the Keychain and the Touch ID prompt is
*procedural* — the app asks macOS whether you are present, then decides on its
own to release. Nothing binds your approval to the secret.

Enrolling a passkey changes that:

```sh
agentcreds passkey enroll     # re-wraps the vault, then removes the Keychain key
agentcreds passkey status
```

The passkey's WebAuthn PRF output derives the key that unwraps your secrets, so
the assertion *is* the key release. Without your approval the key does not exist
in the process. Enrolling a trusted iPhone explicitly adds a second unlock path:
a phone-protected encrypted key capsule permits independently authenticated and
signed phone operations. The Mac provider itself is not cached or downgraded.
Enrollment commits the rewrapped DEKs and passkey configuration in one atomic
vault document, then drops the Keychain copy. Protection becomes active immediately.
Existing array-format vaults remain readable; after a write, older app versions
cannot read the new document format. Do not downgrade after migration.

In passkey mode, CLI `add` and `run` fail before accessing the Keychain. Use the
Mac app to add credentials and MCP to request scoped HTTP handles. Metadata
commands (`ls`, `doctor`, `rm`) remain available.

CDP browser fill is disabled: a loopback endpoint does not establish trusted
browser ownership. Use the browser’s own password manager manually.

**Requires the signed build.** Passkeys need the `associated-domains`
entitlement, which cannot be attached to a bare executable, so a Homebrew
source build stays on the Keychain key. Use the signed archive at
[downloads.ardabot.ai](https://downloads.ardabot.ai/agent-creds/agent-creds-v1.0.2-macos-universal.zip)
and verify it against the
[checksum](https://downloads.ardabot.ai/agent-creds/agent-creds-v1.0.2-macos-universal.zip.sha256).

The relying party is `agentcreds.vercel.app`, which serves the association file
that authorizes this app. Point it elsewhere with `AGENTCREDS_RELYING_PARTY`
(the entitlement has to match).

## Crypto and storage

Envelope encryption: each secret gets its own DEK (ChaCha20-Poly1305 via
CryptoKit), wrapped by a master KEK held in the Keychain. Rotating the KEK only
re-wraps DEKs, never re-encrypts values. Vault, audit log, and identity live in
`~/Library/Application Support/agent-creds`, created `0600` before any bytes are
written.

## Layout

- `Sources/AgentCredsCore` — models, envelope crypto, vault, minters, host
  policy, placeholder DSL, audit log, approval ceremony
- `Sources/agentcredsd` — menubar daemon: MCP server, egress proxy, capture
  window, vault management
- `Sources/agentcreds` — CLI and MCP stdio shim

## Known limitations (v1)

- **The biometric gate is procedural**, enforced by the app rather than bound to
  the crypto. Phase 3's passkey + WebAuthn PRF upgrade makes the ceremony derive
  the unwrap key itself.
- **Agent identity is attribution, not a boundary.** Client names are
  self-reported (pairing tokens are a v1.1 item). On a single-user Mac the real
  boundary was always the ceremony, not the caller's identity.
- **The CLI reads the vault directly**, so local tooling can bypass the daemon's
  ceremony for CLI-initiated reads.
- **Mac-only.** iPhone approval, iCloud Keychain sync, and CloudKit are Phase 2
  and need a signed, provisioned app bundle.
- **Unsigned dev builds** re-prompt for Keychain access on every rebuild; export
  `AGENTCREDS_DEV_KEK_FILE=1` to keep the KEK in a `0600` file instead. Never
  use that outside development.

## Roadmap

- **v1.1** — agent pairing tokens with per-agent revocation; bulk CSV import
- **Phase 2** — signed bundle, iCloud Keychain KEK, CloudKit sync, iPhone
  push-to-approve with Face ID
- **Phase 3** — passkey + PRF crypto-gated ceremonies; provider-native minters
  (STS sessions, OAuth access tokens, GitHub App installation tokens)

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md)
for the development setup and the one invariant every change is measured
against. Participation is governed by our
[Code of Conduct](CODE_OF_CONDUCT.md).

**Found a security bug?** Do not open a public issue — follow
[SECURITY.md](SECURITY.md), which also documents the threat model and the
boundaries that are known limitations rather than vulnerabilities.

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 ArdaBot, Inc.
