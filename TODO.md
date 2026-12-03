# TODO — Project Roadmap and Technique Gaps

This file tracks prioritized work and completion status. Detailed design and
implementation notes live in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md);
keep the two files aligned when scope or milestones change.

## Repository hardening roadmap (reviewed 2026-09-14)

Complete these in order; dependency provenance should be settled before
publishing a container image.

1. [ ] **Resolve third-party licensing and provenance.** `cmc_addext.py` comes
   from [MazX0p/cmc-addext](https://github.com/MazX0p/cmc-addext), which currently
   publishes no explicit license. Obtain redistribution permission or stop
   vendoring it and install it separately. Add `THIRD_PARTY_NOTICES.md` with the
   upstream URL, pinned commit, copyright holder, modifications, and license for
   every bundled third-party component.
2. [x] **Prevent accidental publication of sensitive artifacts.** `.gitignore`
   expanded 2026-12-03: the documented output root `ad-autopwn-*/` (the default
   `--output`, per `parse_args` `:10084`), then a backstop layer for when
   `--output` points elsewhere — credential material and tickets (`*.ccache`,
   `*.kirbi`, `*.pvk`, `*.pfx`, `*.p12`, `*.pem`, `*.key`, `*.kdbx`), dumps and
   captures (`*.dmp`, `*.pcap*`, `*.cap`), harvested-credential filenames
   (`*-hashes.txt`, `*-cracked.txt`, `secretsdump*.txt`, `loot-*.txt`,
   `reset-creds.txt`, `enrich-extracted-creds.txt`), `*.log` (chain.log quotes
   recovered secrets verbatim), plus virtualenvs, Python build/cache dirs and OS
   cruft including `.DS_Store`. Verified no tracked file is matched.
   - Residual risk, not fixed by ignore rules: `Config.work_dir` defaults to
     `Path(".")` (`:231`), so constructing `Config()` directly — a test harness,
     say — writes artifacts into the repo root rather than a run directory.
     `parse_args` always overrides it, so no CLI path is affected. Worth changing
     the default to a temp dir when item 7 (`pyproject.toml`, test layout) lands.
3. [ ] **Add `SECURITY.md` and private vulnerability reporting.** Document the
   supported version policy, how to report unsafe behavior or exposed secrets,
   what evidence to include, and that client names, domains, credentials, hashes,
   and engagement output must be sanitized. Enable GitHub private vulnerability
   reporting instead of directing sensitive reports to public issues.
4. [ ] **Add safe CI and protect `main`.** Create a GitHub Actions workflow for
   Python compilation, `ad-autopwn.py --help`, CLI/README consistency, dependency
   imports, and unit tests for pure logic. Never contact a target or run live
   attack phases in CI. Protect `main` from deletion and force-pushes and require
   the CI check; mandatory PR reviews can wait while there is one maintainer.
5. [ ] **Add contributor/community files.** Add `CONTRIBUTING.md`,
   `CODE_OF_CONDUCT.md`, sanitized bug and feature issue forms, and a pull-request
   template. Bug reports should include version, OS, Python, phase, relevant
   external-tool versions, a minimal reproduction, and redacted output.
6. [ ] **Establish release and version discipline.** Add `--version`, make one
   source authoritative for the version, create `CHANGELOG.md`, tag releases, and
   publish GitHub releases. Start with a curated v4.13.0 release rather than
   automating an unproven release process.
7. [ ] **Make installation reproducible.** Add `pyproject.toml` with Python
   `>=3.10`, package metadata, development checks, and console entry points.
   Record exact commits/checksums for `/opt/tools` dependencies in a lock manifest
   and distinguish required, phase-specific, and optional tools.
8. [ ] **Add a scoped Docker runtime.** Build only after item 7. Start with the
   authenticated and non-L2 phases, a mounted output directory, pinned tools, and
   an image smoke test. Document Linux host networking and opt-in
   `NET_RAW`/`NET_ADMIN`/`NET_BIND_SERVICE` capabilities for L2/listener phases;
   avoid `--privileged` and explain Docker Desktop's L2 limitations.
9. [ ] **Add dependency and release automation.** Configure Dependabot for Python
   and GitHub Actions after CI exists. Add automatic release-note generation only
   after the manual changelog/tag workflow has been used successfully.
10. [ ] **Consider optional project metadata.** Add `CITATION.cff` if academic or
    research citation matters, `FUNDING.yml` if sponsorship is wanted, and a
    devcontainer only after the development/container environment is stable.

## ⚠️ Bugs found by live L2 testing (2026-09-11)

Line references re-pointed at the shipped fixes on 2026-12-03 (they had drifted with the
file); the bug text itself is left as written at the time of testing.

- [x] **BUG 1 (high):** backgrounded `ntlmrelayx` dies on stdin-EOF → every relay
  phase (`arp`, DC relay) captures nothing and the ARP spoof is torn down in ~2 s.
  Fix in `run()` bg branch (`ad-autopwn.py:451`): launch with `stdin=subprocess.PIPE`
  and keep the handle open (`/dev/null` = EOF, does not work) — now at `:483`, with the
  reasoning in the comment at `:471`. The 2 s settle check became `wait_relay_ready`
  (`:532`), which polls instead of sleeping once (`:535` documents why the bare
  `time.sleep(2); poll()` raced). Validated: `sleep infinity | ntlmrelayx` stays up.
- [x] **BUG 2 (med):** prereq gate hard-failed *all* phases, incl. `--dry-run`, when the
  CVE-2025-33073 PoC was absent. Now per-phase: `check_prerequisites` (`:1124`) gates the
  PoC on `CVE_PHASES = {"full", "exploit", "dcsync"}` (`:1142`), and the caller lets
  `--dry-run` through instead of exiting (`:10121`–`:10128`).
- [x] **BUG 3 (low):** pipx tools (mitm6, coercer, wsuks, bloodyAD, sccmhunter) show
  as "not found" because `sudo` strips `~/.local/bin` from PATH. Probe `SUDO_USER`'s
  `~/.local/bin` in `tool_exists` (`:611`).
- [ ] README "Needs more testing": `arp` relay now validated live on-prem — blocked
  only by BUG 1. `wsus`/`pxe` remain N/A on GOAD-Light (no WSUS/PXE services).


## Technique coverage backlog

This is a prioritized list of useful techniques that ad-autopwn does not yet
implement, plus completed work retained for historical context.

## Review method

- Coverage was verified against `ad-autopwn.py` source, rather than relying only
  on README claims, including the NetExec enrichment battery and BloodHound
  auto-action mappings.
- Detections, attack-path pivots, and executed exploits are treated as different
  levels of coverage; a detection alone is not counted as end-to-end support.
- 2026-12-03: cross-checked against the technique list in
  [drak3hft7/Cheat-Sheet---Active-Directory](https://github.com/drak3hft7/Cheat-Sheet---Active-Directory)
  (commit `61e38e2`). Everything else in that cheat sheet is already covered,
  already tracked below, or descoped; the items it surfaced are tagged
  *(cheat-sheet cross-check)*.

Because ad-autopwn is an orchestrator, most gaps involve integrating an existing
tool such as NetExec, Certipy, bloodyAD, or Impacket rather than implementing a
protocol from scratch.

Priority key: **P1** = high-value / commonly needed on engagements · **P2** = useful, moderate effort · **P3** = niche / detection-only parity.

> **Scope decisions**
> - **MSSQL suite — descoped** (owner decision) and not tracked here. Re-raised by the
>   2026-12-03 cheat-sheet cross-check (database links, `xp_cmdshell`, SPN scanning) and
>   left descoped; noted so the decision stays deliberate rather than forgotten.
> - **ACL-edge weaponization — DONE** in v4.13.0 (see the section below).
> - **Interactive post-ex on Windows — out of scope.** `tscon` RDP session hijacking needs
>   an interactive RDP window plus local admin on the host, which does not fit a Linux-side
>   orchestrator. The nearest tracked equivalent is *Privileged Session Abuse* under P2.
> - **Persistence — out of scope.** Golden/Silver tickets, Skeleton Key and DCShadow are
>   persistence rather than escalation. The one exception is ticket forging used to *cross a
>   trust boundary*, tracked under forest/trust abuse below.

---

## P1 — Read-Only Domain Controller (RODC) suite (entire family missing)

ad-autopwn currently has no RODC support (`rodc` = 0 hits in source). This suite
is relevant when the target environment contains an RODC. Tooling candidates:
Impacket, Certipy, and bloodyAD for PRP edits.

- [ ] **RODC Password Replication Policy Control** — modify the RODC's `msDS-RevealOnDemandGroup` / PRP. `T1098`
- [ ] **RODC Credential Caching** — force target creds to cache on a controlled/compromised RODC. `T1098`
- [ ] **RODC krbtgt Secret Extraction** — pull the per-RODC krbtgt secret from a compromised RODC. `T1003`
- [ ] **RODC Golden Ticket** — forge a reusable golden ticket from the per-RODC krbtgt. `T1558.001`
- [ ] **Kerberos Key List (RODC)** — use the RODC golden ticket to request Key List data from a writable DC. `T1558`

---

## P1 — Forest / trust abuse (missing)

Nothing in this family exists today: `trustedDomain`, `enum_trusts`, `forest`,
`extra_sid`, `ticketer` and `raiseChild` are all 0 hits in `ad-autopwn.py`. In a
multi-domain forest the chain therefore stops at child-domain DA and never
reaches Enterprise Admin, despite the README's "Zero-Auth to Domain Admin" claim
being otherwise met.

Design: [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) **Milestone 6A** (6A.0
enumeration → 6A.1 ExtraSids → 6A.2 inter-realm TGT → 6A.3 cross-forest
delegation), with acceptance tests. The two P1 items below map to 6A.0 + 6A.1 and
should ship together, since the escalation needs the enumeration to pick its path.

- [ ] **Child → parent escalation via ExtraSids** *(cheat-sheet cross-check)* — once `dcsync`
      has the **child** domain's krbtgt, forge a golden ticket carrying the forest root's
      `-519` (Enterprise Admins) SID in SID history, then DCSync the root. Highest value for
      the least work in this section: `impacket-raiseChild` automates the whole child→parent
      chain in one command, and `impacket-ticketer -extra-sid` does it manually when the
      automated path breaks. Natural extension of the existing `dcsync` phase rather than a
      new one. `T1558.001` / `T1134.005`
- [ ] **Trust enumeration** *(cheat-sheet cross-check)* — enumerate `trustedDomain` objects
      (direction, transitivity, SID-filtering / quarantine state) and report them as findings,
      so the operator can see whether a trust path exists at all. Prerequisite for both items
      below. Use `bloodyAD get search --filter '(objectClass=trustedDomain)' … --raw` for the
      parseable data (plus `bloodyAD get trusts` for an operator-readable tree) — **not**
      `nxc ldap -M enum_trusts`, which upstream NetExec has removed to a no-op stub
      (verified 2026-12-03). `T1482`
- [ ] **Inter-realm TGT from a trust key** *(cheat-sheet cross-check)* — with the `[In]` trust
      key for a parent or external domain (from `lsadump::trust` equivalents / DCSync of the
      trust account), forge an inter-realm TGT and request a TGS in the target domain. Covers
      the external/forest trusts the ExtraSids path cannot, since SID filtering strips `-519`
      across a forest boundary. `T1558`
- [ ] **Cross-Forest TGT Delegation** — capture a forwardable TGT delegated across a forest trust to escalate into the trusting forest. `T1558`

---

## P1 — Credential harvesting gaps on the way to DA (missing)

Both items sit *before* domain compromise in the chain, which is what makes them
worth more than their size: they produce the next usable credential while the
run is still unprivileged.

Design: [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) **Milestone 8** (8A share
hunting, 8B per-host DPAPI), with acceptance tests.

- [ ] **Share content hunting** *(cheat-sheet cross-check)* — `_enum_share_acls`
      (`ad-autopwn.py:1713`) runs `nxc smb --shares` and classifies Readable / Writable /
      Full-Control, but nothing ever reads what is *inside* a readable share. Secrets in
      share files are among the most common real-world findings, and the access map that
      says where to look already exists. Add `nxc -M spider_plus` (or manspider) to the
      `enum` phase, then regex the harvest for password-shaped strings the way the
      process-cmdline harvest already does. `T1039` / `T1552.001`
- [ ] **Per-host DPAPI harvest** *(cheat-sheet cross-check)* — `run_dpapi_backup`
      (`ad-autopwn.py:5201`) extracts the DPAPI **domain backup key**, but only *after* DCSync,
      which is the wrong end of the chain: per-host DPAPI blobs (browser credentials, saved RDP,
      Credential Manager, vaults) are most useful *before* DA, as the pivot that gets you there.
      The `loot` phase already loops hosts with `nxc smb --sam --lsa` + lsassy
      (`ad-autopwn.py:8902` → `_loot_local_secrets` `:8729`); add `--dpapi` to that loop (DonPAPI as the richer
      alternative) and feed results back into the existing reuse sweep. `T1555.004` / `T1555.003`

---

## ✅ DONE (v4.13.0) — Weaponize ACL edges the BloodHound analysis already detects

Implemented in `ad-autopwn.py` as bloodyAD-driven primitives, auto-fired by `_bh_auto_action`
(map: `_BH_AUTO_ACTION_MAP`). All dry-run-safe. Previously the auto-action chain only fired
WriteSPN, AddKeyCredentialLink, ReadGMSA, GenericAll/WriteAccountRestrictions→RBCD.

- [x] **Force Change Password** — `run_force_change_password` (bloodyAD `set password`, random pw → `reset-creds.txt`). `T1098`
- [x] **WriteDACL** — `run_write_dacl` (grant self GenericAll → chain by type). `T1222.001`
- [x] **WriteOwner / Object Ownership** — `run_write_owner` (`set owner` → GenericAll → chain). `T1222.001`
- [x] **Add Member to Group** / **Add Self to Group** — `run_add_member` (bloodyAD `add groupMember`, prints removal cmd). `T1098`
- [x] **All Extended Rights** — mapped `(AllExtendedRights, User) → force_change_pw`. `T1098`
- [x] **Write Logon Script** — `run_write_logon_script` (`set object … scriptPath`), used as `_takeover_user` fallback when shadow creds fail. `T1098`
- [x] Filled auto-action map gaps: `GenericAll/GenericWrite` on **User** → shadow-creds-or-logon-script; on **Group** → add-self.

Remaining (optional follow-up): grant **DCSync** rights via WriteDACL on the domain head
(bloodyAD `add dcsync`) — not yet wired because BloodHound `target_type` is only User/Computer/Group,
not Domain, in the current edge extraction.

---

## ✅ DONE (M4) — Initial-access / pre-auth findings

Shipped in PRs #6/#7/#8, folded into the `discover` + `enrich` batteries (no new phase).

- [x] **Anonymous LDAP Bind** — `_anonymous_ldap_bind` (nxc null bind + anonymous ldapsearch Root DSE). `T1087.002`
- [x] **Blank Password** — `_test_weak_credentials` (nxc `-p ''`). On by default (`--no-weak-pw` to skip). `T1110.001`
- [x] **Username as Password** — `_test_weak_credentials` (nxc `--no-bruteforce`, user list as password file). `T1110.003`
- [x] **Group Policy Preferences (GPP) cpassword** — `gpp_password` module added to the nxc battery + `consume_nxc_findings` parser → `enrich-gpp.txt`. `T1552.006`

---

## P2 — Delegation / credential-access enumeration (missing or detect-only)

- [ ] **Coercion to TGT (Unconstrained Delegation)** — we *enumerate* unconstrained-delegation hosts but don't
      coerce a DC/host and capture its TGT from a controlled unconstrained-delegation machine. `T1187`
- [ ] **Shadow Credentials Present** — enumerate *existing* `msDS-KeyCredentialLink` entries (we only *write* them). `T1606.002`
- [ ] **DS-Replication rights findings** — surface `GetChanges` / `GetChanges-All` / `In-Filtered-Set` ACEs
      as discrete findings (we do DCSync, but don't report the granular replication ACEs that enable it). `T1003.006`
- [ ] **Domain Password Reuse pivot** — cluster accounts sharing recovered secrets and pivot across them. `T1078.002`

---

## P2 — Fallback primitives for ACL edges we already weaponize (missing)

`_BH_AUTO_ACTION_MAP` (`ad-autopwn.py:9024`) fires exactly one handler per
`(right, target_type)` pair, so an edge is spent if that handler fails: `WriteSPN`
only ever tries `ghost_spn` (CVE-2025-58726), and `GenericAll/GenericWrite` on a
User only ever tries shadow-creds-then-logon-script. The older, dumber roasting
paths below still work where those do not — a patched DC, or no AD CS / PKINIT in
reach — and they return a **cleartext password** rather than a hash, which is
reusable in more places than what the current primitives yield. Both are wiring
over machinery that already exists (`_kerberoast` at `:4977`, `_crack_roast_hashes`
at `:5055`), not new protocol work.

Design: [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) **Milestone 9** (9A targeted
Kerberoast, 9B targeted AS-REP), with acceptance tests. Both helpers roast domain-wide and
hardcode their hashfile names, so each needs a target and a per-target output file first.
The two are **not** symmetrical: `GetUserSPNs` has `-request-user`, but `GetNPUsers` does
not — a single AS-REP target goes in the positional `domain/username` argument instead, so
9B needs a sibling function rather than an extra argument (verified against upstream
impacket, 2026-12-03).

- [ ] **Targeted Kerberoast as a `WriteSPN` fallback** *(cheat-sheet cross-check)* — write a
      plain SPN onto the target account, Kerberoast it, crack, then restore the original
      `servicePrincipalName`. Chain after `ghost_spn` returns failure. `T1558.003`
- [ ] **Targeted AS-REP roast as a `GenericAll`-on-User fallback** *(cheat-sheet cross-check)* —
      flip `DONT_REQ_PREAUTH` in `userAccountControl` (bloodyAD), AS-REP roast, crack, restore
      the flag. No preauth flip exists anywhere in the source today: `DONT_REQ_PREAUTH` appears
      once, in a docstring at `ad-autopwn.py:3321`. `T1558.004`

---

## ✅ DONE (M5) — Lateral-movement surface findings

Shipped in PR #9 as `enumerate_access_surface`, called from `enumerate_targets` (so `--phase enum` + full-auto both run it). Findings → `access-*.txt`.

- [x] **RDP Access** — `nxc rdp` across the subnet. `T1021.001`
- [x] **PowerShell Remoting / WinRM Access** — `nxc winrm`, surfaced as a finding (not just an evil-winrm hint). `T1021.006`
- [x] **Guest Session** — `nxc smb -u Guest -p ''`. `T1135`
- [x] **Share ACL findings** — `nxc smb --shares`, classified Readable / Writable / Full-Control (`_enum_share_acls`). `T1039` / `T1570`
- [~] **DCOM Execution** — deliberately **not** probed separately: it reduces to local-admin, already surfaced by the AdminTo extraction in the BloodHound phase. `T1021.003`

---

## P2 — Privilege escalation via privileged groups (mostly missing)

We already have **Backup Operators (DRSR)**. Additional useful gaps are:

- [ ] **DnsAdmins Abuse** — DNS server DLL load → SYSTEM on the DC (detect; execution is destructive). `T1543.003`
- [ ] **Print Operators Abuse** — driver-load / SeLoadDriverPrivilege escalation path. `T1547.006`
- [ ] **Privileged Session Abuse** — high-value user session on a non-Tier-0 host → scheduled-task impersonation. `T1053.005`
- [ ] **Scheduled Task Execution (session impersonation)** — register a task under a logged-on user's session.
      (We have GPO scheduled-task-**as-SYSTEM** via pyGPOAbuse — related but not the same primitive.) `T1053.005`
- [ ] **Privileged Group Control finding** — explicit terminal-privileged-group membership finding
      (partially covered by our BloodHound high-value analysis; make it a discrete reported finding). `T1098`

---

## P3 — Known-CVE detections (parity gaps)

We already detect **Zerologon, noPac, PrintNightmare** in the enrich battery. Missing:

- [ ] **MS14-068 / Kerberos PAC Forgery** — detect/flag (impacket `goldenPac`-style). `T1187`
- [ ] **MS17-010 (EternalBlue)** — detect SMBv1 RCE exposure (`nxc smb -M ms17-010`). `T1210`

---

## P3 — AD CS

We cover **ESC1–ESC16** via Certipy, plus **ESC1-CMC (KB5014754)**. Missing:

- [ ] **AD CS ESC17 exploitation** — ESC17 *detection* already ships: it is in the priority
      list at `ad-autopwn.py:6088` and in the `detect_only` set at `:6089`, alongside ESC5 and
      ESC12. Only the exploiter is missing. `T1557`

---

## Existing strengths — not gaps

For scope clarity, these capabilities are already implemented:

- **Layer-2 / passive:** ARP spoof + relay, WPAD/mitm6, **WSUS relay**, **PXE boot cred theft**,
  **SCCM NAA theft**, WebDAV coercion, DHCP coercion, NTLM-theft file drops.
- **2026 reflection CVEs:** CVE-2025-58726 (ghost-SPN AP-REQ), CVE-2026-24294, CVE-2026-26128,
  CVE-2025-33073 fallback.
- **ESC1-CMC** KB5014754 `id-cmc-addExtensions` bypass (bundled `cmc_addext.py`).
- **Dollar Ticket**, **RBCD+KCD chain orchestrator**, **TGS sname rewrite**.
- **BadSuccessor / DMSA** (2024) via `nxc -M badsuccessor`, **ADIDNS** nonsecure zones.
- **AppLocker bypass / WSUS update injection** (wsuks), **KeePass vault crack**,
  **NetNTLMv1 → crack.sh DES** machine-hash recovery.

---

## Suggested order of attack

- ~~**MSSQL suite**~~ — descoped (owner decision).
- ~~**Weaponize detected ACL edges** (P1)~~ — ✅ done in v4.13.0 (PR #5).
- ~~**Initial-access cheap wins** (P2)~~ — ✅ done (PRs #6/#7/#8).
- ~~**Enumeration findings** (P2)~~ — ✅ done (PR #9).

Remaining:

1. **Child → parent via ExtraSids** (P1) — smallest diff with the largest reach: one
   `raiseChild`-style step bolted onto the existing `dcsync` phase turns child-domain DA
   into Enterprise Admin. Validate on a multi-domain GOAD.
2. **Credential harvesting gaps** (P1) — share spidering and per-host DPAPI; both extend
   loops that already exist (`enum`, `loot`) and both pay off before DA.
3. **ACL-edge roasting fallbacks** (P2) — cheap resilience for edges we already detect and
   fire; reuses the roast + hashcat machinery unchanged.
4. **Trust enumeration and inter-realm TGT** (P1) — enumeration first, since it is the
   prerequisite for the forest-boundary cases the ExtraSids path cannot reach.
5. **RODC suite** (P1) — self-contained family; only matters when an RODC is present. Needs full-GOAD to validate.
6. **Privileged-group privesc, CVE detections, ESC17 exploitation** (P2–P3) — mostly detections.
