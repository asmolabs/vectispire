# Your account and the second factor

Every account can add a time-based second factor (TOTP) to its own sign-in, from **Account** in
the top bar — and **an administrator must** (see below). The same page lists your sessions.

This is distinct from the MFA your identity provider enforces. If you sign in through
[single sign-on](sso.md), the second factor is the realm's business and this page is not where it
is configured; the factor here protects accounts that sign in with a password.

![My account: identity, role, TOTP second-factor enrolment and factor replacement.](../assets/screens/en/account.png)

## Enrolment happens in two steps, because that is what makes it safe

The server offers a secret, and **nothing is switched on until a first code has been verified**.

Without that confirmation a clock that is out of sync, or a secret copied wrong, would only show
at the next sign-out — that is, at the worst possible moment, to somebody who can no longer get
in to fix it.

A refused code keeps the enrolment open. Six digits with thirty seconds of life: getting one wrong
is ordinary, and reissuing a fresh secret over a typo would mean copying everything again.

**The confirmation asks for your current password too.** With a session alone, whoever held one —
stolen, or left open on a desk — could put your second factor on their own phone, and you would have
no code to remove it with. A wrong password counts against the account as a wrong sign-in does, and
past the same ceiling the confirmation answers `429`. An account that signs in only through the
provider has no password it knows, and no use for this factor.

## Every role but a plain user signs in with a second factor

The password alone of an account that holds a role opens nothing (ASVS V6.3.3). **Every role is concerned
except User**: the administrators, and also the platform governor, the CISO, the auditor, the audit reader
the security champion and, since 2.0.0-rc.1, the developer — each holds something a stolen password should
not open: the gate policy and every target, the record of everyone's actions, approvals that settle, triage
requests, tickets and repositories registered under its name. Such an account that has no second
factor yet — the first account the installation created, an account just given a role, one whose factor an
administrator reset — is taken straight from the sign-in to the enrolment: the secret, the password and
a first code, the recovery codes. Until then that session may do nothing else; the server refuses every
other route to it with `403` and the code `second-factor-required`, whatever the screen shows.

**Once the factor is on, you sign in again**, with its code. The session the password opened is ended
by the enrolment rather than promoted: it proved a password, and a factor enrolled on it proves only
that whoever held it chose one — the next sign-in proves both, and gets a token of its own.

- Giving an account a role closes its sessions (any role change does): its next sign-in asks for the
  factor.
- These accounts do not remove their own factor: the screen does not offer it, and the server refuses
  it. To change phones, **replace** it (see below) — no administrator is needed. If both the phone
  and the backup codes are lost, an administrator resets it (see below) and you enrol a new one at
  your next sign-in. **Keep two administrators**: one alone who lost both has nobody to reset its factor.
- Such an account that signs on through the provider is held to the provider's second factor instead
  (see [single sign-on](sso.md#the-second-factor-belongs-to-the-provider)).
- API keys are not sessions and are not concerned: no administrative route accepts a key.

## Locked out of your own factor

**If the phone is gone but you still have a recovery code**, you need nobody: sign in with the password
and a recovery code, then [replace the factor](#changing-phones-replaces-the-factor), proving the current
one with a second recovery code. That is how a lone administrator gets back in.

If the phone is gone and the recovery codes with it, or a factor you did not enrol is on the account,
an administrator resets it from the users screen: the factor is removed and your sessions close, and
you sign in with your password alone until you enrol again — an administrator enrols again at once. If somebody else may have used the
account, ask for a password reset as well — that is what revokes the API keys.

**Keep two administrators**, and keep each one's recovery codes where the phone is not: an administrator
who loses both the phone and every recovery code is then reset by the other, from the users screen. The
bootstrap variables (`VECTISPIRE_BOOTSTRAP_USERNAME`, `_PASSWORD`) are read only while no account exists,
and no setting or route clears a factor without an administrator.

**When no other administrator can** — a lone administrator who lost everything —, whoever operates the
server runs, where Vectispire runs and with its database settings (Vectispire 2):

```bash
vectispire reset-second-factor the-administrator --confirm the-administrator
```

It does what the screen's reset does — the factor removed, the sessions closed — and writes it to the audit
log, its mirror and the SIEM under the operating system's user and the host. The name is asked twice. It
refuses an unknown or deactivated account, and refuses while another active administrator holds a factor,
since the reset is then theirs to make from the screen; `--force` overrides that last refusal only. The next
sign-in with the password goes straight to the enrolment. Then promote a second administrator.

## The recovery codes are shown once

The server stores them encrypted and will not return them again. The screen says so **before** showing them,
because the alternative is somebody closing the tab expecting to find them later.

Store them the way you store any other break-glass credential. They are the only way back in when
the phone is gone.

## There is no QR image, and that is said rather than hidden

Drawing one takes another dependency, which is not a decision to make in passing for a product
that pins every image by digest. The secret is shown in groups of four — the manual entry every
authenticator application accepts — and the `otpauth://` URI stays copyable.

## Removing the factor needs a code

Current or recovery, and it is the server that requires it — and never an administrator's own. Without that, a workstation left
unlocked for a minute would be enough to disarm the factor protecting the account, which would
empty the protection of its meaning.

## Changing phones replaces the factor

Enrolling again while a factor is active is refused: replacing it with no proof of the old one would let
anybody at an unlocked workstation move the account's second factor onto their own phone. Instead,
**Account → Replace my second factor** — open to every account, and the way an account that may not
remove its own changes phones:

1. The screen shows a new secret; add it to the new app. Nothing changes yet: the current factor keeps
   working.
2. Type the code the new app shows, **a code from the current app or a recovery code**, and your password.
   All three are checked; the new code first, so a typo does not spend a recovery code.
3. The new secret replaces the old one at once, and **new recovery codes are shown, once** — the old ones,
   used or not, no longer work.

The replacement is asked from a session that proved the factor — one opened with its code or a recovery
code. A session the password alone opened (before the factor existed, say) is refused with `403
second-factor-required`: sign in again with the code first.

**Every other session of the account is ended**, and any sign-in waiting for a code of the old factor
with it: a phone that changes hands may be the reason for the change, and a session opened with it must
not outlive it. The session you replaced it from stays — it just proved both factors. API keys are not
touched: they were never opened with the factor; a password change is what revokes them.

A wrong current code counts against the account's budget of wrong codes, as at sign-in (see below), and a
wrong password against the password's. The replacement is in the [audit log](audit-log.md) as
`USER_UPDATED` ("second factor replaced"), signalled to the SIEM as an account change (`VECTI-SEC-010`); a
recovery code spent to prove it is `VECTI-SEC-006`, as at sign-in.

## A code opens once

A code accepted at sign-in, or to confirm the enrolment, is refused if presented again, even
inside its thirty seconds. A recovery code is spent the moment it is accepted, including by two
sign-ins presenting it at the same instant: only one of them gets in. If a code you have just
typed is refused, wait for the next one.

## Wrong codes count against the account

A sign-in challenge dies after three wrong codes, and the account absorbs **five wrong codes per
fifteen minutes across challenges**. Past that, sign-in answers `429` with `Retry-After` even
with the right password, and the right code clears the count. Only somebody who knows the
password can spend it — so if this happens to you and it was not you, change your password.

Wrong codes are also counted **over twenty-four hours: twenty at most**. A right code does not clear
that count — it empties as its wrong codes age. Five every quarter of an hour, day after day, would
otherwise leave whoever holds your password a real chance of guessing a code within a month. Past
twenty, `Retry-After` says when the oldest of them leaves the day; an administrator who
[resets your second factor](users-and-teams.md) clears the count with it.

Password failures are counted per account, whatever spelling of the username opened it, and per
caller address as the server resolves it through the trusted proxies (`VECTISPIRE_TRUSTED_PROXIES`, see [installation](../getting-started/installation.md));
a `client_id` sent by the client is no longer read. An IPv6 caller counts as its /64: a host picks its
addresses within it at will. The name is folded as the database compares it — case, accents, and the
letters MySQL equates with others (`ß` and `ss`, `æ` and `ae`…) — so no spelling of an account gets a
counter of its own. A name no account can hold — anything but letters, digits, `.`, `_` and `-` — opens
no account at all, even where the database would have read past a soft hyphen or an invisible character:
it is refused like an unknown name, so sign in with the account's name as it was created. A successful sign-in clears the account's count
and the name's, not the address's: signing in to one's own account does not erase the failures the
same address made against others.

## Failures from many places

Three budgets count password failures over a sliding quarter of an hour: **five** per account (and per
name typed) from one address, **twenty** per address across every account, and **fifty** per account
from every address together. Each is a [setting](../reference/configuration.md#authentication).

The first two refuse with `429` and the code `rate-limited`. The third is the one a guess spread over
many addresses meets, and it **does not lock you out**: anyone who knows your username could otherwise
keep you out by failing fifty times from ten machines. Past it, a sign-in is refused with `429`, the
code `account-throttled` and `Retry-After` only when it comes from an address that has not signed in to
the account in the last thirty days (`VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION`). From your usual
place you sign in as usual, held to that address's own five. From a new place:

- **with a second factor**, type your code under the password — the sign-in screen shows the field
  once it has been refused this way. The password and the code are checked together, and the answer is
  a session or the same refusal, whichever of the two was wrong;
- **without one**, wait for the time shown, or sign in from a device you have used before.

The refusal comes before the password is checked, and says nothing about whether the account exists:
an unknown name past its budget is refused the same way. Each refusal is in the
[audit log](audit-log.md) as `LOGIN_BLOCKED` (signalled `VECTI-SEC-007`), and the server logs one
warning per account and quarter of an hour while its budget is spent. If you see it on your account,
somebody is guessing your password: make it a long one, and enrol a second factor.

"Address" is the address the server resolves through the trusted proxies, its /64 in IPv6 — so somebody
behind the same office egress as you shares your exemption, and meets that address's own ceilings
instead. An account that has never signed in — or not in thirty days, or whose owner's address changed —
has no usual place, and without a second factor waits like anyone else while the budget is spent. A
known address stays known after a password change or reset until its thirty days run out; it is still
held to its own five.

## Your sessions

![My sessions: active sessions with start time, last activity, expiry, client address and revocation controls.](../assets/screens/en/sessions.png)

**Account → My sessions** lists where your account is signed in now (ASVS V7.5.2): when each session
began and was last used, when it ends at the latest, the address and the browser it was opened from, and
which one is this. A session is named there by an id of its own — never by its token, nor by the hash the
server keeps of it.

- **End** one you do not recognise: its token stops working at once.
- **End every other session** keeps only this one — what to do after using a shared computer, or when a
  session you do not know appears.
- Ending this one is signing out.

Ending another session asks for a recent sign-in: if this session began more than five minutes ago, the
server answers `403` with `reauthentication-required`, and the screen offers to sign in again — a token
stolen from this browser cannot shut its owner out of the others. Each ending is in the
[audit log](audit-log.md) as `SESSION_ENDED`, and signalled to the SIEM as an account change.

## Related

- [Single sign-on](sso.md) — delegating authentication, and the second factor, to a provider.
- [Users and teams](users-and-teams.md) — roles, and what each one may do.
