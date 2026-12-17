# 0022 — Cloning over HTTPS uses a managed token, bound to one host

**Date:** 2026-09-25 · **Status:** accepted · **Decider:** Laurent Boucher

## Context

Vectispire clones over SSH with managed deployment keys, and over HTTPS without credentials. A
private repository reachable only over HTTPS — the common case behind a corporate proxy, or on a
forge that issues personal or project access tokens rather than deployment keys — had one way in:
the token written into the URL, `https://user:token@host/project.git`.

That works and it is the wrong place for a secret. The URL is stored **in the clear** in
`t_repository.url`, next to rows whose other secrets are encrypted; it has to be masked on every
screen, message and audit line (`RepositoryUrl.redact` exists for that reason alone); and it
travels to whichever agent claims the scan, whatever that agent's credentials mode promised.

## Decision

**An HTTPS token is a managed credential, like a deployment key, and it is bound to one host.**

- A new store, `t_git_token`: a name, the **host** it is issued for, an optional user name, and the
  token encrypted with the row as its context (`SecretCipher`), so a ciphertext copied into another
  row does not decrypt. The token is never returned by any route.
- A repository references either an SSH key or an HTTPS token, never both, and the reference must
  match the URL: a token only for an `https://` URL **on the token's host**, a key only for SSH.
- **The token is presented to its host and to nothing else.** The clone supplies it through a
  credentials provider that answers only for that host, so a redirect to another host — or a
  repository URL somebody points elsewhere — receives no credential. Without the binding, attaching
  a forge token to a repository whose URL names another server would send the token there.
- It reaches the scan the way a deployment key does: decrypted by the control plane, handed only to
  an executor whose credentials mode is `delegated`, sealed to the agent's announced key, and
  refused by an agent that announced a sealing key if it arrives in the clear. A `local` agent
  receives no token, as it receives no key.
- **New credentials in a URL are refused** on entry, with a message pointing to the tokens screen.
  Existing URLs keep working — refusing them on upgrade would stop those scans without a word — and
  stay masked as before.

## Consequences

- One more encrypted store, one more screen, one more field on the repository form.
- The agent protocol gains an optional field on the repository target. An agent that predates it
  ignores the field and clones without credentials, which fails with "requires authentication" —
  visible, and fixed by upgrading the agent.
- A `local` agent cannot clone a private repository over HTTPS: JGit does not read git credential
  helpers, and the host's own configuration is SSH-only today. That is the same promise the mode
  makes for keys, and it is stated rather than worked around.
- Rotating a token is replacing it: the old row is deleted once no repository uses it, like a key.
- **The ciphertext is bound to the row's id, not to its host** (reviewed before 1.0). The host is
  written once, when the token is added — no route edits it, and moving a token to another host is
  adding a new one; `GitTokenHostTest` fails on a second writer. Binding the host into the context
  would only stop a hand on the database, which can as well create an administrator or rewrite a
  repository's URL, and it would cost a re-seal of every stored token. A route that edits a token's
  host reopens this: the host goes into the context first.

## Amendment — the ciphertext is bound to the host too (2026-12-17, Vectispire 2)

**The last consequence above is reversed: a token is sealed for its row *and* its host**
(`git_token:<id>:<host>:token`). The 1.0 review weighed a hand on the database as able to do worse
anyway. It cannot read a secret: it holds no key. Renaming a token's host and pointing a repository
there was the one way it had to be *sent* a token in the clear — every other rule of this decision
presents the token to its host only, and the host was the one thing those rules trusted without
checking. With the host in the associated data, a row whose host was rewritten opens nothing.

- **Tokens sealed for their row alone are not used as they are**: those of a database converted from
  Vectispire 1, whose bytes are the JVM's. A context accepted where a token is used would leave the
  host as free as before. The start says how many there are; a scan that needs one fails saying the
  token cannot be decrypted.
- **They are carried over by a pass asked for by name**, `vectispire reseal-secrets
  --bind-git-token-hosts`, once, after the hosts on the tokens screen were looked at: it seals each
  for the host its row names that day. A routine re-seal does not do it, and says what to run.
  Otherwise, a ciphertext kept from before could be put back beside a host of someone's choosing and
  be bound there by the next key rotation. Nothing stored in the database can stand for the operator's
  word, so it is a flag.
- The cost the review named is paid once: one command at the switch, part of the upgrade drill.
