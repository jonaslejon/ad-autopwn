# Implementation Plan — Closing the adscan Feature Gap

Companion to [`TODO.md`](./TODO.md). That file lists *what* is missing; this file is *how* to
build it, grounded in ad-autopwn's actual architecture.

**Line references.** All `:NNNN` anchors below were re-verified line by line against
`ad-autopwn.py` at **10,425 lines, at commit `6e9486f` (PR #12) on 2026-12-03**, and each one
lands on the `def`, literal or block the surrounding text names.

Anchors rot fast. They had first drifted 50–900 lines before this pass; then PR #12 landed
mid-review and moved **all 58 of them** by 1–2 lines, because it edited 135 lines spread through
the file. A one-line shift is worse than a large one — it still points at plausible code, so it
reads as correct. **Re-verify before relying on any anchor**, and re-run the check against the
current `HEAD` when revising this document rather than trusting the number you find here.

**External-tool flags.** Flags and module names marked *verified* were read on **2026-12-03** from
upstream source at `main`/`master` — NetExec (`nxc/modules/*.py`,
`nxc/protocols/{smb,ldap}/proto_args.py`), bloodyAD (`bloodyAD/cli_modules/{get,add,set,remove}.py`)
and Impacket (`examples/{ticketer,raiseChild,secretsdump,getST,GetUserSPNs,GetNPUsers}.py`,
`impacket/examples/utils.py`) — **not** from an installed copy: none of the AD toolchain (`nxc`,
`impacket-*`, `bloodyAD`, `certipy`) is present on the authoring machine.

Reading the source rather than trusting memory caught **four wrong commands** in this document's
own first draft, each marked ⚠️ where it appears: `nxc -M enum_trusts` no longer exists (6A.0),
`GetNPUsers` has no `-request-user` (9B), `raiseChild` takes no `@host` and has no `-dc-ip`
(6A.1), and the scheduled-task module is `schtask_as`, not `schtask` (6B). It also surfaced three
flags that simplify the design: `secretsdump -just-trust-keys` (6A.2), `secretsdump -rodcNo` /
`-rodcKey` / `-use-keylist` (M3), and `bloodyAD set object --bak` (9A).

Upstream `main` is still not necessarily what the engagement box has. Re-run `--help` and
`nxc -L` there before writing the code.

---

## 0. Architecture recap — the five extension points

ad-autopwn is a **single-file orchestrator**: every capability is a `run_*(cfg: Config) -> bool`
function that shells out through one executor. Adding a technique almost always means wiring one
of these five seams — you rarely write protocol code, you drive an existing tool (`nxc`,
`certipy`, `bloodyAD`, `impacket-*`).

| # | Seam | Where | Use it to add… |
|---|------|-------|----------------|
| 1 | **`run(cmd, cfg, …)`** | `ad-autopwn.py:451` | Any external-tool invocation. Honors `--dry-run`, bg, timeout, `outfile`. **Never call `subprocess` directly.** |
| 2 | **`Config` dataclass** | `:128` | New options/flags + runtime state. Add field → wire in `parse_args()` (`:9815`). |
| 3 | **`--phase` choices + `match cfg.phase`** | `:9997` and `:10197` | A new standalone phase (e.g. `mssql`, `rodc`, `trusts`). |
| 4 | **nxc battery `runs` list + `consume_nxc_findings`** | `:7940` / `:8118` | A new *detection* that runs post-auth and feeds findings. |
| 5 | **`_BH_AUTO_ACTION_MAP` + `_bh_auto_action`** | `:9024` | Auto-firing a primitive off a BloodHound ACL edge. |

Auth is already abstracted — reuse these, don't rebuild:
`cfg.auth_args` / `cfg.auth_string` (impacket), `_nxc_auth_args(cfg)` (`:564`),
`_bloody_auth_args(cfg)` (`:571`). `tool_exists(name)` (`:611`) gates optional deps.
`ok()/detail()/log/phase_header()/success_box()` are the output convention.

### Reusable recipe A — add a new phase

1. Write `run_<name>(cfg: Config) -> bool`. First line: `phase_header("…")`. Gate optional
   tools with `tool_exists(...)`. Every command goes through `run(...)`.
2. Add `"<name>"` to the `--phase` `choices=[…]` list (`:9997`).
3. Add a `case "<name>":` block in `main()`'s `match cfg.phase` (`:10197`+), with the same
   `if not cfg.has_creds: log.error(...); sys.exit(1)` guard the sibling phases use.
4. If it belongs in the zero-to-DA chain, add a gated call inside `run_full_auto()` (`:9333`)
   behind a `cfg.no_<name>` flag.
5. Add any `--<name>-*` options as `Config` fields + `parse_args()` wiring.

### Reusable recipe B — add a detection module

1. Append a tuple to the `runs` list in `run_nxc_enrichment()` (`:7940`):
   `("<label>", "<proto>", <target>, "<module>", [<extra args>])`.
2. Add a parser branch in `consume_nxc_findings()` (`:8118`) that reads `nxc-<label>.txt`,
   extracts the `[+]` findings, appends creds to `extracted_creds` / flags to `summary_lines`.
3. **Verify the exact nxc module name** against the installed `nxc` version before shipping
   (module names drift between releases).

### Reusable recipe C — weaponize a BloodHound edge

1. Add `(right, target_type) -> "action"` to `_BH_AUTO_ACTION_MAP`.
2. Add an `elif action == "…":` dispatch arm in `_bh_auto_action()` (`:8447`) calling your
   `run_*` primitive. The cap (8) and de-dupe are already handled.

---

## Milestone 1 — MSSQL suite  — ❌ DESCOPED

The MSSQL family (10 techniques) is intentionally **out of scope** per owner decision. Left
here as a heading only so milestone numbering below is stable. No work planned.

---

## Milestone 2 — Weaponize detected ACL edges  — ✅ DONE (v4.13.0)

**Shipped.** Implemented as bloodyAD-driven primitives, auto-fired from BloodHound edges via
`_BH_AUTO_ACTION_MAP` + `_bh_auto_action`. All dry-run-safe (verified: each primitive emits its
exact bloodyAD command under `--dry-run` and never executes).

New functions in `ad-autopwn.py`:
- `run_force_change_password(target, cfg)` — `set password` (random complex pw → `reset-creds.txt`).
- `run_add_member(group, member, cfg)` — `add groupMember` (default member = self; prints removal cmd).
- `run_write_dacl(target, cfg)` — `add genericAll` (grant self full control).
- `run_write_owner(target, cfg)` — `set owner` → `add genericAll`.
- `run_write_logon_script(target, cfg)` — `set object … scriptPath` (fallback in `_takeover_user`).
- `_takeover_user` / `_weaponize_control` — after full control, chain by type
  (Computer→RBCD, User→shadow-creds-or-logon-script, Group→add-self).
- Map additions: ForceChangePassword/AllExtendedRights (User)→reset; GenericAll/Write (User)→takeover,
  (Group)→add-self; WriteOwner/Owns and WriteDacl (User/Computer/Group)→full-control-then-chain.

Follow-up (optional, not done): WriteDACL→**DCSync** on the domain head (`bloodyAD add dcsync`) —
blocked only because the current edge extraction tags targets as User/Computer/Group, not Domain.

<details><summary>Original design notes (for reference)</summary>

We already **detect** these edges in `analyze_bloodhound_data` (`:9054`) and list them as
actionable; we just don't fire them. `bloodyAD` is already a dependency (`_bloody_auth_args`,
used at `:2962`), so each is a one-command primitive.

**New primitives** (mirror `run_shadow_credentials`'s shape):

| Technique | New fn | bloodyAD command (through `run()`) |
|---|---|---|
| Force Change Password | `run_force_change_password(target, cfg)` | `bloodyAD … set password <target> <NewPass>` |
| Add Member to Group | `run_add_member(group, member, cfg)` | `bloodyAD … add groupMember <group> <member>` |
| WriteOwner / Ownership | `run_write_owner(target, cfg)` | `bloodyAD … set owner <target> <us>` → then GenericAll |
| WriteDACL | `run_write_dacl(target, cfg)` | `bloodyAD … add genericAll <target> <us>` (or `add dcsync` on the domain head) |
| Write Logon Script | `run_write_logon_script(target, cfg)` | `bloodyAD … set object <target> scriptPath -v <unc>` |

**Wiring:** extend `_BH_AUTO_ACTION_MAP` + `_bh_auto_action` (recipe C):
```
("ForceChangePassword", "User")     -> "force_change_pw"
("Owns"/"WriteOwner", "*")          -> "write_owner"
("WriteDacl", "*")                  -> "write_dacl"
("AddMember", "Group")              -> "add_member"
```
Keep the existing cap (8) and de-dupe. For WriteDACL→WriteOwner→GenericAll, chain by having
`write_owner` fall through to `write_dacl` then the existing `rbcd`/`shadow_creds` arms — this
composes cleanly with what's already there.

**Add-Self-to-Group / All-Extended-Rights** are the same `bloodyAD` calls with the member being
`cfg.username`; no new tool.

</details>

---

## Milestone 3 — RODC suite  (P1, self-contained: 5 techniques)

**Goal:** new `rodc` phase, only meaningful when an RODC exists.
**Tools:** `bloodyAD`/`ldapmodify` (PRP edits), `impacket-secretsdump`, `impacket-ticketer`, impacket keylist.

- `detect_rodc(cfg) -> list[str]` — LDAP filter `(&(objectClass=computer)(primaryGroupID=521))`
  (Read-Only DCs) via `nxc ldap`/`bloodyAD get search`. Gates the whole phase.
- `_rodc_prp_add(rodc, principal, cfg)` — add target to `msDS-RevealOnDemandGroup` /
  Allowed-list. Covers **RODC PRP Control** + **RODC Credential Caching**. `bloodyAD add …`.
- `_rodc_extract_krbtgt(rodc, cfg)` — `impacket-secretsdump` against the RODC for its per-RODC
  krbtgt (`krbtgt_<n>`). Covers **RODC krbtgt Secret Extraction**. secretsdump already has
  first-class RODC support — **`-rodcNo`** (the RODC's krbtgt number), **`-rodcKey`** and
  **`-use-keylist`** (verified in upstream `examples/secretsdump.py`), so the krbtgt extraction
  and the Key List attack are both flags on a tool already in the dependency set, not new code.
- `_rodc_golden(cfg, krbtgt_hash, rodc_id)` — `impacket-ticketer` with the RODC krbtgt +
  KRBTGT number. Covers **RODC Golden Ticket**.
- `_rodc_keylist(cfg, ticket)` — impacket keylist attack against a writable DC using the forged
  ticket. Covers **Kerberos Key List (RODC)**.
- `run_rodc_attack(cfg) -> bool` — chains detect → PRP → cache → extract → golden → keylist.

Config: `no_rodc: bool`. Dispatch: creds required. Reuse ccache handling patterns from
`run_dollar_ticket` (`:7330`) / `rewrite_spn_in_ccache` (`:6855`). **Effort:** M.

---

## Milestone 4 — Initial-access cheap wins  — ✅ DONE (PRs #6/#7/#8)

Shipped, folded into `discover` (`run_credential_discovery`) and the `enrich` battery — no new phase.

- **Blank Password** & **Username-as-Password** — `_test_weak_credentials` (nxc `-p ''`, and the
  user list as password file with `--no-bruteforce`). On by default; `--no-weak-pw` to skip.
- **Anonymous LDAP Bind** — `_anonymous_ldap_bind` (nxc null bind + anonymous `ldapsearch` Root DSE).
- **GPP cpassword** — `gpp_password` module added to the nxc battery `runs` list + a
  `consume_nxc_findings` parser → `enrich-gpp.txt`.

---

## Milestone 5 — Enumeration/surface findings  — ✅ DONE (PR #9)

Shipped as `enumerate_access_surface`, called from `enumerate_targets` (so `--phase enum` and
full-auto both run it). Read-only; findings → `access-*.txt`.

| Finding | Command | MITRE | Status |
|---|---|---|---|
| Guest Session | `nxc smb <subnet> -u Guest -p ''` | T1135 | ✅ |
| RDP Access | `nxc rdp <subnet> <auth>` | T1021.001 | ✅ |
| WinRM / PS-Remoting | `nxc winrm <subnet> <auth>` (a real finding, not just an evil-winrm hint) | T1021.006 | ✅ |
| Readable/Writable/Full-Control Share | `nxc smb <subnet> <auth> --shares` → `_enum_share_acls` classifies ACLs | T1039/T1570 | ✅ |
| DCOM Execution | — | T1021.003 | omitted — reduces to local-admin, already surfaced by AdminTo |

---

## Milestone 6 — Trust abuse, privileged-group privesc, CVEs, ESC17  (6A is P1; 6B–6D are P2–P3 detections)

Trust abuse was promoted to **P1** by the 2026-12-03 coverage review and is broken out as 6A
below. The rest of the milestone is unchanged long-tail detection work.

### 6A — Forest / trust abuse  (P1, 4 techniques)

**Why P1.** The family is entirely absent: `trustedDomain`, `enum_trusts`, `forest`, `extra_sid`,
`ticketer` and `raiseChild` are all 0 hits in source. In a multi-domain forest the chain therefore
stops at child-domain DA and never reaches Enterprise Admin — the one place where the README's
"Zero-Auth to Domain Admin" claim is otherwise met but structurally short.

**Tools:** `bloodyAD` (LDAP reads), `nxc ldap`, `impacket-raiseChild`, `impacket-ticketer`,
`impacket-secretsdump`, `impacket-lookupsid`. No new dependency — all are already required or
already gated through `tool_exists()`.

#### 6A.0 — Trust enumeration  (foundation — build first)

Everything below needs to know *which* trusts exist and whether SID filtering applies, so this is
the prerequisite, not a nice-to-have. Follows M5's pattern: no new phase, fold into existing enum.

- ⚠️ **`nxc ldap -M enum_trusts` is gone — do not plan around it.** In current NetExec the module
  is a stub that logs `"[REMOVED] This module moved to the --dc-list LDAP flag."` and does nothing
  (`nxc/modules/enum_trusts.py`, verified 2026-12-03). That redirect is also misleading: `--dc-list`
  enumerates domain controllers, not trusts. `--trusted-for-delegation` was removed the same way
  (→ `--find-delegation`). The only nxc route left is the BloodHound collector
  (`nxc ldap … --bloodhound -c Trusts`), which is far heavier than one LDAP query.
- **Primary, machine-readable:** `bloodyAD … get search --base <domainDN>
  --filter '(objectClass=trustedDomain)' --attr trustPartner,trustDirection,trustType,trustAttributes,securityIdentifier --raw`
  with `_bloody_auth_args(cfg)` (`:571`). Parameter names `base` / `filter` / `attr` / `raw` are
  verified against bloodyAD's `get` module. Pass `--raw` so the bitmask integers arrive unformatted
  — bloodyAD otherwise prettifies values and the parser becomes version-fragile.
- **Human-facing extra:** `bloodyAD … get trusts [--transitive]` exists and renders a trust tree
  (`A->B`, `A-<B`, `A-<>B`). Nice for the operator-visible finding, but it prints an **ASCII tree**,
  not attributes — never parse it. Use it *in addition to*, not instead of, the `get search` call.
- `enumerate_trusts(cfg) -> list[dict]` wraps the above.
- `_parse_trusts(text) -> list[dict]` — pure parser, unit-testable with no network, structured like
  `_parse_gmsa_hashes` (`:7997`). Decode the bitmasks rather than printing raw integers:
  - `trustDirection`: 0 disabled · 1 inbound · 2 outbound · 3 bidirectional
  - `trustAttributes`: `0x1` non-transitive · `0x4` **quarantined (SID filtering on)** ·
    `0x8` forest-transitive · `0x40` treat-as-external · `0x400` PIM
  - `trustType`: 1 downlevel (NT) · 2 uplevel (AD) · 3 MIT
- **Classify each trust** as *intra-forest* (6A.1 viable — SID filtering is off by default inside a
  forest) or *forest/external* (6A.1 blocked: quarantine strips a foreign `-519`, so 6A.2 is the
  path). This classification is the branch that selects the escalation route; it is the single most
  important output of 6A.0.
- Persist `trusts.txt` + a finding line per trust. Capture each partner's `securityIdentifier`
  here, plus our own domain SID (`bloodyAD get object` on the domain head, else
  `impacket-lookupsid`), onto new `Config` fields so 6A.1/6A.2 never re-query.
- **Where it runs:** call from `enumerate_targets` (`:1786`), exactly as `enumerate_access_surface`
  was wired in M5, so `--phase enum` and full-auto both pick it up. **Effort:** S.

#### 6A.1 — Child → parent via ExtraSids  (the payoff)

Smallest diff with the largest reach in this milestone: it converts a result the tool *already
achieves* into forest-wide compromise.

- **Hook point:** `_check_dcsync_result` (`:2225`) already parses `secretsdump.txt` for the
  `krbtgt:` line and prints "GOLDEN TICKET possible" (`:2234`–`:2239`). Escalate from there when
  all three hold: DCSync succeeded · 6A.0 found an intra-forest trust to our forest root · we are
  not already in the root. Nothing new needs to be collected.
- **Primary path:** `run_raise_child(cfg) -> bool` → `impacket-raiseChild
  <child.fqdn>/<user>:<pass>`, which discovers the root, pulls its krbtgt, forges the ExtraSids
  golden ticket and DCSyncs the root in one command.
  - ⚠️ **The target is an identity only — no `@<host>` and no `-dc-ip`.** Its own usage examples
    are `raiseChild.py childDomain.net/adminuser[:mypwd]`, it parses the argument with
    `parse_identity` (which handles `domain/user:pass` and *not* an address), and its `-dc-ip`
    option is **commented out** in the source, with the note that the DC is derived from the
    domain FQDN. Appending `@<child_dc>` would be swallowed into the password.
  - **Consequence for ad-autopwn:** this is the one command in the chain that cannot be handed a
    DC IP, so it needs working DNS for the child domain FQDN. `_run_secretsdump` passes `-dc-ip`
    precisely because "FQDN may not resolve from attacker box" (`:2209`), so on a filtered or
    DNS-poor pivot raiseChild will fail where the rest of the chain works. Treat the manual
    fallback below as the *expected* path there, not an edge case.
  - **Never pass `-target-exec`** — it PSEXECs the root DC; this phase stays read-only against AD.
    (`-targetRID` is likewise unnecessary; it defaults to `500`.)
  - **Do pass `-w <pathname>`**, which writes the forged golden ticket out in ccache format
    (verified against upstream `examples/raiseChild.py`). Without it the ticket is used once and
    discarded; with it the operator keeps a reusable forest-root credential as a run artifact —
    which is also why `*.ccache` must be git-ignored first (see Safety below).
- **Fallback** when raiseChild's discovery or DNS fails:
  `_forge_extrasids_ticket(cfg, krbtgt_hash, child_sid, root_sid)` →
  `impacket-ticketer -nthash <child krbtgt> -domain-sid <child SID> -extra-sid <root SID>-519
  -domain <child.fqdn> Administrator`, then `KRB5CCNAME` + `impacket-secretsdump -k -no-pass
  -just-dc <root DC>` → `secretsdump-root.txt`. Reuse the ccache env handling already proven in
  `run_dollar_ticket` (`:7330`) and `rewrite_spn_in_ccache` (`:6855`).
  - Ticketer's positional argument is "username for the newly created ticket", and **`-domain`
    and `-domain-sid` are both `required=True`** — always pass them. `-extra-sid` accepts a
    **comma-separated list**, so several SIDs can ride along in one ticket if needed.
  - Unlike raiseChild, `secretsdump` *does* take `-dc-ip`, so the fallback works from a pivot
    where the primary path cannot resolve the domain.
- **Safety:** ticket forging is client-side crypto — **nothing is written to AD**, so unlike RODC
  PRP edits or ESC4 this needs no cleanup registration. The only artifacts are files under
  `cfg.work_dir`; roadmap item 2 (`.gitignore` for `*.ccache` / `*.kirbi` / hashes) should land
  before this ships, or a run directory will leak forest-wide credentials into git.
- **Config:** `no_trust_escalation: bool` to opt out in full-auto; `--root-domain` / `--root-dc`
  overrides for when discovery fails. **Effort:** S–M.

#### 6A.2 — Inter-realm TGT from a trust key

Covers what 6A.1 cannot: external and cross-forest trusts, where quarantine SID filtering discards
a foreign `-519`.

- **Don't scrape the full dump — ask for the keys.** secretsdump has dedicated
  **`-trust-keys`** and **`-just-trust-keys`** options (verified in upstream
  `examples/secretsdump.py`). `-just-trust-keys` returns only the inter-realm trust keys, which
  is a far cleaner and more stable input than regexing `<PARTNER>$` lines out of a `-just-dc`
  dump. Parse that instead; keep it a pure function, unit-testable against a fixture.
- `_forge_interrealm_tgt(...)` → `impacket-ticketer` with the trust key and
  `-spn krbtgt/<TARGET.REALM>` plus our domain SID, then `impacket-getST` for a service in the
  target realm, consumed with `-k -no-pass`.
- **Flags verified** against upstream `examples/ticketer.py` (2026-12-03): `-nthash`, `-aesKey`,
  `-domain-sid`, `-extra-sid`, `-spn`, `-groups`, `-user-id`, `-duration`, `-impersonate` are all
  present, so both this and 6A.1's manual fallback are expressible today. Still gate behind
  `tool_exists()` and degrade to an operator hint rather than hard-failing a full-auto run.
- A **detection-plus-emitted-command first cut** is acceptable here and matches this milestone's
  convention for fragile paths. **Effort:** M (execution), S (first cut).

#### 6A.3 — Cross-forest TGT delegation  (pre-existing item, now downstream of 6A.0)

- Unchanged in substance: aim the existing coercion plumbing `try_dc_coercion` (`:1994`) across an
  **inbound** trust and capture the forwardable TGT with krbrelayx's unconstrained-delegation mode.
  6A.0 now tells it which trusts are inbound instead of guessing.
- **Shared dependency:** this needs the same missing capability as TODO's P2 *"Coercion to TGT
  (Unconstrained Delegation)"* — today `dcsync_attack` (`:2098`) picks a delegation host and then
  does an **NTLM relay** to the DC (`:2152`+), never a krbrelayx TGT capture. Build that once and
  both items close. **Effort:** M.

#### 6A acceptance tests

- **Unit, no network:** `_parse_trusts` bitmask decoding, including a quarantined external trust and
  a forest-transitive one; and the trust-account parser against a fixture `secretsdump.txt`.
- **`--dry-run`:** assert the emitted `raiseChild` / `ticketer` / `secretsdump` command lines are
  exactly right and that no ticket is forged and no file written outside `cfg.work_dir`.
- **Live:** Proxmox GOAD with a multi-domain forest (per *Testing strategy* above). Mark ✅ only
  when the chain yields a **root-domain krbtgt** in `secretsdump-root.txt`. A forged ticket, or
  raiseChild exiting 0, is partial coverage — the same bar Milestone 7 sets.
- **Negative:** a single-domain forest must skip cleanly with a "no trusts" finding, not an error,
  and must not delay a full-auto run.

### 6B — Privileged-group privilege escalation  (P2)

- **DnsAdmins / Print Operators / Privileged Session Abuse** (`T1543.003`/`T1547.006`/`T1053.005`)
  — detections in the nxc battery / BloodHound analysis. DnsAdmins & PrintNightmare-style are
  destructive → follow adscan and mark **"Detected · not executed (safety)"**; emit the manual
  exploit command via `detail()`. Privileged-session abuse maps onto BloodHound `HasSession` +
  a scheduled-task primitive (`schtasks` or `nxc -M schtask_as` — the module is **`schtask_as`**,
  not `schtask`; verified against upstream's module list). **Effort:** S each (detect), M (session exec).

### 6C — Known-CVE detections  (P3)

- **MS14-068** (`T1187`) & **MS17-010** (`T1210`) — detections. MS17-010:
  `("ms17-010", "smb", subnet, "ms17-010", [])` in the battery (recipe B), one line. MS14-068:
  patch-level heuristic + `impacket-goldenPac` hint. **Effort:** S.

### 6D — AD CS ESC17 exploitation  (P3)

- ESC17 **detection already ships** — it is in the priority list and the `detect_only` set in
  `run_adcs_attack` (`:6073`, specifically `:6088`–`:6089`, alongside ESC5 and ESC12). Only the
  exploiter is outstanding: extend `run_adcs_attack` once `certipy` ships ESC17 support, gated
  behind a certipy-version check, falling back to the existing detection + operator note.
  **Effort:** S.

---

## Milestone 7 — Certified Pre-Owned AD CS coverage  (P1–P3)

**Goal:** accurately implement the 18 offensive techniques defined in SpecterOps' *Certified
Pre-Owned* paper. Do not count a Certipy finding, a generic certificate request, or a supporting
primitive as end-to-end exploitation.

**Primary reference:** Will Schroeder and Lee Christensen, [*Certified Pre-Owned: Abusing
Active Directory Certificate Services*, v1.0.1](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf).
The report has three unnumbered front-matter pages, so a PDF viewer's page number is three
higher than the page printed in the report. The links below use PDF-viewer page numbers.

| ID | Paper section | Printed pages | PDF reference |
|---|---|---:|---|
| THEFT1 | Exporting Certificates Using the Crypto APIs | 38–40 | [PDF page 41](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=41) |
| THEFT2 | User Certificate Theft via DPAPI | 40–42 | [PDF page 43](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=43) |
| THEFT3 | Machine Certificate Theft via DPAPI | 42–44 | [PDF page 45](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=45) |
| THEFT4 | Finding Certificate Files | 44–46 | [PDF page 47](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=47) |
| THEFT5 | NTLM Credential Theft via PKINIT | 46–49 | [PDF page 49](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=49) |
| PERSIST1 | Active User Credential Theft via Certificates | 49–52 | [PDF page 52](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=52) |
| PERSIST2 | Machine Persistence via Certificates | 52–54 | [PDF page 55](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=55) |
| PERSIST3 | Account Persistence via Certificate Renewal | 54 | [PDF page 57](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=57) |
| ESC1 | Misconfigured Certificate Templates | 54–61 | [PDF page 57](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=57) |
| ESC2 | Misconfigured Certificate Templates | 61–63 | [PDF page 64](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=64) |
| ESC3 | Misconfigured Enrollment Agent Templates | 63–67 | [PDF page 66](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=66) |
| ESC4 | Vulnerable Certificate Template Access Control | 67–70 | [PDF page 70](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=70) |
| ESC5 | Vulnerable PKI Object Access Control | 70 | [PDF page 73](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=73) |
| ESC6 | EDITF_ATTRIBUTESUBJECTALTNAME2 | 70–73 | [PDF page 73](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=73) |
| ESC7 | Vulnerable Certificate Authority Access Control | 73–78 | [PDF page 76](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=76) |
| ESC8 | NTLM Relay to AD CS HTTP Endpoints | 78–81 | [PDF page 81](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=81) |
| DPERSIST1 | Forging Certificates with Stolen CA Certificates | 82–89 | [PDF page 85](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=85) |
| DPERSIST2 | Trusting Rogue CA Certificates | 89–90 | [PDF page 92](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=92) |
| DPERSIST3 | Malicious Misconfiguration | 90–91 | [PDF page 93](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf#page=93) |

### Audited baseline

| Status | Technique IDs | Current state |
|---|---|---|
| ✅ Implemented | THEFT5, ESC1, ESC4, ESC6, ESC8 | PKINIT-to-NT-hash, direct SAN abuse, template modify/exploit/restore, CA-wide SAN abuse, and HTTP enrollment relay have dedicated paths. |
| 🟡 Partial | THEFT2, ESC2, ESC3, ESC5, ESC7 | Supporting code or detection exists, but the paper's complete attack chain is not implemented. |
| ❌ Missing | THEFT1, THEFT3, THEFT4, PERSIST1–3, DPERSIST1–3 | No dedicated end-to-end workflow. |

The README's current “ESC1–ESC16 exploitation” wording must be narrowed until each ID has a
technique-specific executor and a passing live-lab test. Detection-only findings must remain
labelled as such.

### 7A — Complete the partial implementations  (P1)

- **THEFT2 — user certificate theft via DPAPI.** `run_dpapi_backup` only retrieves the domain
  DPAPI backup key. Add `run_user_certificate_theft(host, cfg)` using SharpDPAPI/DonPAPI to
  enumerate user certificate stores, recover the matching DPAPI masterkey and private key, and
  export a PFX. Record the source user, thumbprint, EKUs, expiry, and output path. Feed recovered
  authentication certificates into `_adcs_auth_pfx` without replacing `cfg` credentials until
  identity verification succeeds.
- **ESC2 — Any Purpose / no-EKU template.** Remove ESC2 from the ESC1-style `-upn
  administrator` branch. First request the Any Purpose or SubCA certificate as the caller. For an
  Any Purpose certificate, locate a compatible enrollment-agent target template and perform the
  second `certipy req -pfx <agent.pfx> -on-behalf-of <DOMAIN\\Administrator>` request. Treat a
  SubCA certificate as a separate signing/trust case and never report domain escalation merely
  because the first PFX was issued.
- **ESC3 — enrollment agent.** Implement the required two-template chain: request the
  Certificate Request Agent PFX, select a template marked as an ESC3 target, request on behalf of
  the chosen principal with `-pfx` + `-on-behalf-of`, then authenticate the resulting PFX. Add
  explicit output fields for the agent template and target template so they cannot be conflated.
- **ESC5 — vulnerable PKI object ACLs.** Preserve detection, but parse each controlled object's
  type and right into a concrete dispatcher: CA computer → existing RBCD/S4U takeover;
  certificate template → ESC4; CA/Enrollment Services object → ESC7; NTAuth/RootCA container →
  DPERSIST2. Unsupported object/right pairs remain “detected, manual action required” rather than
  falling through to a generic certificate request.
- **ESC7 — CA permissions.** Enumerate ManageCA and ManageCertificates separately. For
  ManageCA, add the caller as an officer before enabling SubCA, requesting, issuing, and
  retrieving the certificate. For ManageCertificates-only access, act only on an eligible pending
  request. Journal whether officer membership or SubCA publication already existed and remove
  only changes made by this run, including failure paths.

### 7B — Add the missing certificate-theft workflows  (P2)

- **THEFT1 — CryptoAPI/CNG export.** Add an opt-in `cert-theft` phase that inventories
  `CurrentUser\\My` and `LocalMachine\\My`, filters authentication-capable certificates, and
  exports keys through the Windows certificate APIs. Keep CAPI/CNG patching for non-exportable
  keys behind an additional high-risk flag because it tampers with cryptographic processes or
  LSASS. Retrieve exported PFX files and delete only the temporary remote files created by the
  run.
- **THEFT3 — machine certificate theft via DPAPI.** With local-admin/SYSTEM access, invoke
  SharpDPAPI `certificates /machine` (or an equivalent tested collector), recover DPAPI_SYSTEM,
  pair machine-store certificates with private keys, and export PFX files. Verify the recovered
  certificate maps to the expected computer account before offering PKINIT/S4U follow-on.
- **THEFT4 — certificate file triage.** Extend `run_loot` to search scoped shares and user/server
  directories for `.pfx`, `.p12`, `.pkcs12`, `.pem`, `.key`, `.crt`, `.cer`, `.jks`, `.keystore`,
  and `.keys`. Download candidates, fingerprint and inspect EKUs locally, run `pfx2john`/John only
  when password cracking is enabled, and deduplicate by certificate thumbprint. Never classify a
  certificate-only file as usable unless its private key is also available.

### 7C — Add explicit account-persistence workflows  (P2)

Create a standalone, opt-in `adcs-persist` phase; do not run it from `full`. Add
`--persist-technique {user,machine,renew}`, `--pfx`, `--pfx-password`, `--cert-template`, and
`--cert-principal` options.

- **PERSIST1 — user certificate enrollment.** Enumerate published authentication templates the
  current user can enroll in, request a certificate as that user (without an alternate admin SAN),
  verify the mapped identity through PKINIT, and save issuer/serial/not-before/not-after metadata.
- **PERSIST2 — machine certificate enrollment.** Require an explicit computer principal and its
  authenticated machine context or credentials. Request from a machine-authentication template,
  verify the computer identity, then reuse the existing S4U2Self path only when the operator asks
  for validation.
- **PERSIST3 — renewal.** Load an existing PFX, validate its issuer, identity, validity, and renewal
  window, then call `certipy req -pfx <old.pfx> -renew`. Preserve both old and renewed artifacts
  and verify that the renewed certificate maps to the same principal.

### 7D — Add explicit domain-persistence workflows  (P3, high impact)

These techniques require `--allow-domain-persistence`, a single explicitly selected technique,
and a named target principal. They must never be auto-fired by BloodHound or `full`.

- **DPERSIST1 — stolen CA key / forged certificate.** Add CA-certificate discovery and backup
  using Certipy CA backup or the THEFT3 machine-DPAPI path, verify the private key matches the
  enterprise CA certificate, then forge a leaf certificate with `certipy forge`/ForgeCert. Require
  explicit UPN and SID, verify the chain and mapped identity, and keep CA key material in a
  permission-restricted output directory.
- **DPERSIST2 — rogue trusted CA.** Generate an offline CA and leaf certificate, snapshot the
  exact multivalued `NTAuthCertificates` and RootCA attributes, publish only the new CA values,
  and verify Schannel/PKINIT separately. Register cleanup that removes certificates by exact DER
  value rather than restoring a stale whole-object snapshot.
- **DPERSIST3 — malicious AD CS configuration.** Support one minimal reversible persistence
  primitive first: grant a controlled principal a specific right on a named certificate template,
  or change one named template flag. Save the original security descriptor/configuration before
  mutation, provide an immediate rollback command, and prove byte-for-byte restoration in the
  lab before expanding to additional PKI objects.

### Milestone 7 acceptance tests

- Unit-test command construction, Certipy/collector output parsing, identity mapping, and artifact
  metadata without network access. A generic successful return code is never sufficient.
- Build isolated AD CS lab fixtures for every ID: two-template ESC3, split ManageCA/officer ESC7,
  exportable/non-exportable user and machine keys, renewal windows, a software-protected CA key,
  and disposable NTAuth/template objects.
- For every mutating technique, capture before/after state and force failures after each mutation
  to prove cleanup. Tests must assert that pre-existing rights, officer membership, and published
  templates are not removed.
- Mark a technique ✅ only after the complete chain produces the expected mapped principal in a
  live lab. Certificate issuance alone is partial coverage.

---

## Milestone 8 — Credential-harvesting gaps  (P1, 2 techniques)

Added by the 2026-12-03 coverage review. Both sit **before** domain compromise in the chain, which
is what makes them worth more than their size: they produce the next usable credential while the
run is still unprivileged. Neither is a new family — each extends a loop that already exists.

### 8A — Share content hunting  (`T1039` / `T1552.001`)

`_enum_share_acls` (`:1713`) already runs `nxc smb <subnet> <auth> --shares` and classifies
Readable / Writable / Full-Control into `access-*.txt`, called from `enumerate_access_surface`
(`:1740`). Nothing ever reads what is *inside* a readable share — so the tool knows where the
secrets are and never looks. Secrets in share files are among the most common real-world findings.

- `_spider_shares(cfg, subnet, auth) -> list[Path]` — **two passes**, which keeps the loud one
  opt-in: first a metadata-only pass (`nxc smb <subnet> <auth> -M spider_plus` with downloads
  disabled) to list filenames; then a download pass restricted to names matching the allow-list.
- **Recipe B does not fully apply here.** spider_plus writes **JSON to its own output folder**
  rather than `[+]` lines on stdout, so the parser reads that JSON, not the battery's usual stdout
  convention. Verified option keys (upstream `nxc/modules/spider_plus.py`, 2026-12-03):
  `DOWNLOAD_FLAG` (default False — the metadata pass is already the default), `STATS_FLAG`,
  `EXCLUDE_EXTS` (default `ico,lnk`), `EXCLUDE_FILTER` (default `print$,ipc$`), `MAX_FILE_SIZE`
  (default 51200), `OUTPUT_FOLDER`. Metadata lands at `<OUTPUT_FOLDER>/<host>.json`.
- ⚠️ **Always pass `OUTPUT_FOLDER` explicitly.** The module's own docstring and its code disagree
  on the default (`NXC_PATH/nxc_spider_plus` vs `NXC_PATH/modules/nxc_spider_plus`), so a
  hardcoded read path will silently find nothing on some versions. Point it inside `cfg.work_dir`
  and the ambiguity disappears — which it should be anyway, so findings live with the run.
- `_parse_spider_json(path) -> list[dict]` — pure parser → `(host, share, path, size, mtime)`.
  Unit-testable against a fixture, structured like `_parse_gmsa_hashes` (`:7997`).
- **Name allow-list** (cheap, no download): `unattend.xml`, `sysprep*.xml`, `Groups.xml` (GPP),
  `web.config`, `*.config`, `*.ps1`/`*.bat`/`*.cmd`/`*.vbs`, `id_rsa*`, `*.ppk`, `*.ovpn`,
  `*.kdbx`, `*.pfx`/`*.p12`, `*.bak`, `*.sql`, `passwords*`, `creds*`.
- **Content patterns:** `_loot_processes` (`:8528`) already greps Win32_Process command lines for
  `--password`-style secrets. Factor that pattern set into one module-level constant and share it,
  rather than duplicating regexes at a second call site.
- **Hand off, don't re-implement:** `*.kdbx` hits go to the existing `_loot_keepass` (`:8644`)
  cracker; GPP `Groups.xml` hits to the existing `gpp_password` consumer in
  `consume_nxc_findings` (`:8118`).
- **Safety / OPSEC.** Downloading share contents is noisy *and* pulls client data onto the
  attacker box. Gate the download pass behind `--spider-shares` (off by default; the metadata-only
  pass is fine in `enum`), cap total bytes, keep every byte under `cfg.work_dir`, and honor
  `--dry-run`. Pair with roadmap item 2 — a run directory full of client files must never be
  committable. **Effort:** M.

### 8B — Per-host DPAPI harvest  (`T1555.004` / `T1555.003`)

`run_dpapi_backup` (`:5201`) extracts the DPAPI **domain backup key**, but only *after* DCSync —
the wrong end of the chain. Per-host blobs (browser credentials, saved RDP, Credential Manager,
vaults) are most useful *before* DA, as the pivot that gets you there.

- The `loot` loop is the natural home: `run_loot` (`:8902`) already calls three per-host
  harvesters in sequence (`:8925`–`:8927`) — `_loot_local_secrets` (`:8729`), `_loot_processes`
  (`:8528`), `_loot_keepass` (`:8644`). Add a fourth sibling.
- `_loot_dpapi(host, cfg) -> int` — mirror `_loot_local_secrets`'s exact signature and
  `return harvested` contract. Drive `nxc smb <host> <auth> --dpapi`. **Flag verified** against
  upstream `nxc/protocols/smb/proto_args.py` (2026-12-03): `--dpapi` takes `nargs="*"` with
  `choices={"cookies", "nosystem"}`, so bare `--dpapi`, `--dpapi cookies` (adds browser cookies)
  and `--dpapi nosystem` (skips SYSTEM blobs — the quieter choice) are all valid. Feed recovered
  secrets to
  `_record_machine_hashes` (`:8029`) so `_pth_reuse_sweep` (`:8861`) picks them up with no extra
  wiring — that feedback loop is the point.
- **Ordering win worth coding explicitly:** if `dpapi-backupkey.pvk` already exists in
  `cfg.work_dir` from a prior `run_dpapi_backup`, pass it, which decrypts *other* users'
  blobs on the host; without it DPAPI is limited to the current user's masterkeys.
- DonPAPI as the richer alternative behind `tool_exists("DonPAPI")`, degrading to the nxc path.
  Never hard-fail a full-auto run on a missing optional tool. **Effort:** S–M.

### Milestone 8 acceptance tests

- **Unit, no network:** `_parse_spider_json` against a fixture; the shared secret-pattern constant
  against known-positive *and* known-negative strings (a regex that matches everything is worse
  than none).
- **`--dry-run`:** assert no download pass is emitted without `--spider-shares`, and that
  `_loot_dpapi` emits its command and writes nothing.
- **Live (GOAD):** a planted `unattend.xml` and `.kdbx` in a readable share must both surface, and
  DPAPI must recover at least one stored credential from a host with a saved browser/RDP secret.
  Mark ✅ only when a recovered secret reaches the run summary — a clean exit code is not coverage.
- **Negative:** no readable shares, or no DPAPI blobs, must skip cleanly without an error and
  without delaying full-auto.

---

## Milestone 9 — Fallback primitives for ACL edges  (P2, 2 techniques)

`_bh_auto_action` (`:8404`) dispatches exactly **one** handler per `(right, target_type)` from
`_BH_AUTO_ACTION_MAP` (`:9024`), with the arms at `:8447`+. An edge is therefore *spent* if its
single handler fails. These two add a second chance on the two highest-frequency edges, using
roasting machinery that already exists — wiring, not protocol work.

**Shared caveat, and it dictates ordering:** both return a *hash*, and a password only if hashcat
succeeds. They belong **after** the deterministic primitives in each ladder, never before.

### 9A — Targeted Kerberoast behind `WriteSPN`  (`T1558.003`)

Today `("WriteSPN", "User"/"Computer") -> "ghost_spn"` → `try_ghost_spn_upgrade` (`:2942`), which
needs CVE-2025-58726 unpatched *and* `SeEnableDelegation` for its UAC write (`:2962`). When either
is missing, the edge yields nothing.

- `run_targeted_kerberoast(target, cfg) -> bool`:
  1. Plant a plain SPN: `bloodyAD … set object <target> servicePrincipalName -v ops/<rand>` — the
     identical call already exists at `:7525`; reuse its shape.
  2. Roast **that account only**. `_kerberoast` (`:4977`) cannot: it invokes GetUserSPNs with
     `-request` for the whole domain and hardcodes `kerberoast-hashes.txt`. Add `-request-user
     <target>` plus an `outfile` parameter (or a thin `_kerberoast_user` wrapper) writing
     `kerberoast-targeted-<target>.txt`, so a targeted roast never clobbers the broad roast's
     hashfile. `-request-user` is **verified present** in upstream `examples/GetUserSPNs.py`
     (2026-12-03), alongside `-outputfile` — so unlike 9B this needs no change of command shape.
  3. Crack with `_crack_roast_hashes(hashfile, 13100, "Targeted Kerberoast", cfg)` (`:5055`) —
     unchanged.
  4. **Restore** the SPN. `_cleanup_ghost_spn` (`:7445`) is the template, including the inverse
     command at `:7452` and the `cfg.no_cleanup` guard. Register cleanup **before** the roast so a
     crash mid-chain still reverts.
     - Worth using here: `bloodyAD set object` takes a **`--bak`** flag that "prints the command to
       restore the original attribute value". On a target that already *has* SPNs, a blind
       `remove object … servicePrincipalName -v <ours>` is right, but `--bak` captures the true
       prior state — cheap insurance for an attribute we did not author. Applies to any
       `set object` write, including 9B's and the existing ghost-SPN path.
- **Dispatch:** chain it as the failure path of the existing `ghost_spn` arm rather than adding a
  map key, so one `WriteSPN` edge tries both in order and the cap-of-8 accounting stays honest.
  **Effort:** S.

### 9B — Targeted AS-REP roast behind `GenericAll`-on-User  (`T1558.004`)

Today `("GenericAll"/"GenericWrite", "User") -> "user_takeover"` → `_takeover_user` (`:7303`):
shadow credentials, then a logon-script fallback. Shadow creds need PKINIT/AD CS in reach; the
logon script needs the victim to log on. AS-REP roasting needs neither.

- `run_targeted_asrep(target, cfg) -> bool`:
  1. `bloodyAD … add uac <target> -f DONT_REQ_PREAUTH` — exact pattern at `:2962`
     (`add uac … -f TRUSTED_FOR_DELEGATION`). No preauth flip exists in source today.
  2. Request the AS-REP for that user. ⚠️ **`GetNPUsers` has no `-request-user`** — unlike
     GetUserSPNs. Its flags are `-request`, `-usersfile`, `-format`, `-outputfile` only (verified
     against upstream `examples/GetNPUsers.py`, 2026-12-03), and `-request` enumerates
     domain-wide. A single target goes in the **positional** argument instead, which takes
     `[[domain/]username[:password]]`:
     `impacket-GetNPUsers <domain>/<target> -no-pass -format hashcat -outputfile
     asrep-targeted-<target>.txt -dc-ip <dc>`. That is the right shape anyway — once
     `DONT_REQ_PREAUTH` is set the AS-REQ needs no credentials at all. Note GetNPUsers rejects
     `-no-pass` with an empty username and no `-usersfile`, so the target must always be present.
  2b. `_asrep_roast` (`:5012`) cannot be reused as-is: it hardcodes `asrep-hashes.txt` and builds
     either the authenticated `-request` form or the `-usersfile` form. Add a sibling
     `_asrep_roast_user(target, cfg, outfile)` rather than overloading it — the command shape
     differs, not just the arguments.
  3. `_crack_roast_hashes(hashfile, 18200, "Targeted AS-REP", cfg)`.
  4. **Restore:** `bloodyAD remove uac <target> -f DONT_REQ_PREAUTH`, under `cfg.no_cleanup`.
- **Dispatch:** insert as the middle rung of `_takeover_user`'s existing ladder — shadow creds →
  targeted AS-REP → logon script — because it is cheaper and faster than waiting for a logon.
  **Effort:** S.

### Milestone 9 acceptance tests

- **Unit:** command construction for both (targeted flag present, per-target outfile correct), and
  that each cleanup command is the exact inverse of its write.
- **`--dry-run`:** write, roast and restore lines all emitted; nothing executed.
- **Live (GOAD):** with a `WriteSPN` edge and a deliberately weak service password, the chain must
  produce a cracked password **and** leave `servicePrincipalName` / `userAccountControl`
  byte-identical to the pre-run state. Capture before/after, and force a failure after the write to
  prove the restore path runs — the bar Milestone 7 sets for every mutating technique.
- **Negative:** an uncrackable password must report the hash, mark the edge partial, and still
  restore.

---

## Cross-cutting concerns

- **Dry-run safety is mandatory.** Because everything routes through `run()`, honoring
  `--dry-run` is free — *provided you never call `subprocess` directly and never write to the
  directory outside a guard*. New destructive steps (RODC PRP edits, ACL rewrites, MSSQL CLR)
  must, like ESC4/RBCD/ghost-SPN, register cleanup and respect `cfg.no_cleanup` (`:2755`,
  `_cleanup_ghost_spn` `:7445` are the templates).
- **Findings/reporting.** adscan's differentiator is its report. Consider a structured
  `cfg.findings: list[dict]` (technique, MITRE id, status, evidence path) accumulated by each
  phase and dumped as JSON in `print_summary` — cheap now, and the basis for any future
  MITRE-mapped report. Add the field to `Config` and append from each new primitive.
- **Coverage doc.** Mirror adscan: keep a `COVERAGE.md` in-repo and update it per technique so
  the README's "25+" claim tracks reality. Each milestone PR updates it.
- **Optional-dep gating.** New tools (`MSSQLPwner`, newer `certipy`) must go through
  `tool_exists()` / `find_tool()` and degrade to an operator hint when absent — never hard-fail
  a full-auto run.

## Testing strategy

- **`--dry-run` first** on every new phase — assert the emitted command lines are correct before
  any live fire (this is how the repo already validates L2 paths per the README's "Needs more
  testing" section).
- **GOAD / GOAD-Light on AWS** provides the existing cloud/routed-network baseline (README
  "Tested against"). It ships multiple DCs and remains useful for validating functionality that
  does not require Layer-2 access.
- **GOAD on the Proxmox cluster** is the second live test environment and the preferred lab for
  Layer-2 paths that AWS cannot expose (ARP, WPAD/LLMNR, DHCPv6, WSUS, and PXE). Before each
  test, confirm that the attacker VM and targets share the intended bridge/VLAN and that the
  exact topology is isolated from production networks.
- Use the Proxmox GOAD deployment for RODC (M3) and forest-trust (M6A) validation when those roles
  are present. If the current topology lacks an RODC or multi-forest trust, add an isolated test
  role/topology rather than treating an untestable path as verified. Record which environment,
  GOAD variant, network segment, and topology were used in the PR or test report.
- Unit-test the pure parsers (priv-enum output, trust enumeration, share-ACL classification) the
  way `_parse_netntlmv1` / `_parse_gmsa_hashes` are structured — no network needed.

## Suggested sequence & effort

| Order | Milestone | Effort | Why here |
|---|---|---|---|
| ✅ | **M2 — Weaponize ACL edges** | S | Done in v4.13.0 (PR #5). |
| ✅ | **M4 — Initial-access wins** | S | Done (PRs #6/#7/#8). |
| ✅ | **M5 — Surface findings** | S–M | Done (PR #9). |
| ❌ | **M1 — MSSQL suite** | — | Descoped (owner decision). |
| 1 | **M6A.0 + M6A.1 — Trust enum + child→parent ExtraSids** | S–M | Promoted to P1 (2026-12-03). Smallest diff with the largest reach: turns an outcome the tool already reaches into forest-wide compromise. Enumeration is the prerequisite, so the two ship together. |
| 2 | **M8 — Credential-harvesting gaps** | S–M | Both extend existing loops (`enum`, `loot`) and pay off *before* DA, so they improve every run rather than only the end of one. |
| 3 | **M9 — ACL-edge roasting fallbacks** | S | Cheap resilience for edges already detected and fired; reuses the roast + hashcat machinery unchanged. |
| 4 | **M3 — RODC suite** | M | Self-contained; validate on Proxmox GOAD with an RODC role. |
| 5 | **M7A — Complete partial AD CS paths** | M | Correct overstated coverage before adding more techniques. |
| 6 | **M7B/M7C — Certificate theft + account persistence** | M–L | Reuse the corrected PFX inventory/authentication pipeline. |
| 7 | **M6A.2/M6A.3 — Inter-realm TGT + cross-forest delegation** | M | Forest-boundary cases; 6A.3 is cheaper once TODO's P2 "Coercion to TGT" exists, so sequence them together. |
| 8 | **M6B/M6C/M6D — Groups / CVEs / ESC17 exploit** | S–M | Mostly detections; finish the long tail. |
| 9 | **M7D — Domain persistence** | L | High-impact work; implement only after rollback tests exist. |

M2/M4/M5 are shipped and merged. Remaining, in order: **M6A (trust abuse)**, **M8 (credential
harvesting)**, **M9 (ACL-edge fallbacks)**, **M3 (RODC)**, **M6B–D (long tail)**, and
**M7 (Certified Pre-Owned AD CS completion)**.

Every item in `TODO.md`'s technique backlog now has a design section here.
