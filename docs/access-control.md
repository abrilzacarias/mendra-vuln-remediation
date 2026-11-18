# Access control in Mendra: inheriting GitLab's authority model

## Problem

Mendra exposes actions with different levels of consequence. Some are read-only
(browse findings, view a proposed fix, read the dashboard). Others change shared
state: merging the Merge Request that carries a fix, un-drafting a patch so it
can be merged, marking a finding as a false positive (which also mutes the same
code in later scans), discarding a patch, or editing the per-repository scan
policy.

The question is who is allowed to perform each action. The naive answer is to
build a role system inside Mendra — a `roles` table, an `admin`/`reviewer`/
`viewer` enum, and permission checks against it. This document explains why
Mendra deliberately does **not** do that, and instead mirrors the access level
each user already holds on the corresponding GitLab project.

## Design principle: one source of truth

Mendra's second core invariant is that *every fix lands through a Merge Request
that a human approves*. The authority to approve and merge therefore already
lives in GitLab: protected branches, merge-access levels, and approval rules are
configured per project by whoever owns it. A parallel role system in Mendra
would duplicate that authority and, worse, let the two models drift apart — a
user demoted in GitLab but still "admin" in Mendra would be a security hole that
no one notices until it is exploited.

So the principle is: **GitLab is the single source of truth for who can do what;
Mendra inherits that authority rather than re-declaring it.** Concretely, every
user carries a GitLab *access level* on each project they can see:

| Level | GitLab role | In Mendra |
|------:|-------------|-----------|
| 10 | Guest | — (cannot connect) |
| 20 | Reporter | View findings, patches, dashboard (read-only) |
| 30 | Developer | View + mutate Mendra-only state (false positive, discard) |
| 40 | Maintainer | The above + merge (as GitLab allows) |
| 50 | Owner | The above + change repository scan policy |

The thresholds are a policy choice and can be tuned; the important part is that
the *number* comes from GitLab, not from Mendra.

## Two classes of action

The write actions split into two groups, and they are enforced differently.

### 1. GitLab-backed actions — enforcement is already inherited

Merging an MR and un-drafting a patch are GitLab operations. Mendra performs
them by calling the GitLab API **with the reviewer's own OAuth token**, never
with a service/admin token:

```python
# backend/app/api/patches.py — merge_patch_mr
client = GitLabClient(oauth_token=fresh_access_token(db, user))
...
client.merge_merge_request(project_id, mr_iid, sha=mr["sha"])
```

Because the call is made as the acting user, GitLab itself applies that user's
permissions, protected-branch rules, and approval requirements. A user without
merge rights receives a `403`, which Mendra surfaces as *"GitLab does not allow
you to merge !<iid>"*. **No Mendra-side check is required for these actions to
be secure** — the enforcement is a property of using the user's token. The MR
also lands in GitLab's audit log under the reviewer's name, not Mendra's, which
preserves accountability.

The only weakness here is user experience: the button is shown to everyone, so a
read-only user discovers the limit only after clicking and failing.

### 2. Mendra-only actions — enforcement must be added

Some actions never touch GitLab, so GitLab cannot guard them:

- **Mark / unmark a false positive** — also suppresses the finding in future
  scans (RF-GATE-01), so it is a policy decision with lasting effect.
- **Discard a patch** / **override-publish a draft** — change Mendra's own
  record of a patch's lifecycle.
- **Edit repository configuration** — severity threshold, minimum engine
  confidence, engine toggles, exclusion paths. These silently change what gets
  scanned and patched for *everyone* on the project.

For this group there is no inherited `403`; Mendra is the only enforcement point.
This is the single place where a server-side access check adds real protection
rather than cosmetic polish.

## Implementation

### Access-level lookup

A helper resolves a user's effective level on a project by asking GitLab with
that user's token — the same request `connect_repository` already makes:

```python
def gitlab_access_level(user: User, project_id: int, db: Session) -> int:
    proj = httpx.get(
        f"{settings.gitlab_url}/api/v4/projects/{project_id}",
        headers={"Authorization": f"Bearer {fresh_access_token(db, user)}"},
    ).json()
    perms = proj.get("permissions") or {}
    project = (perms.get("project_access") or {}).get("access_level") or 0
    group = (perms.get("group_access") or {}).get("access_level") or 0
    return max(project, group)
```

The result is short-lived and can be cached per session to avoid a GitLab call
on every action.

### Server-side guard (the real protection)

A dependency factory gates the Mendra-only mutation endpoints:

```python
def require_repo_access(min_level: int):
    def dep(repository_id: str, user: User = Depends(current_user),
            db: Session = Depends(get_db)) -> None:
        if gitlab_access_level(user, _project_id(repository_id, db), db) < min_level:
            raise HTTPException(403, "Insufficient GitLab access for this action")
    return dep
```

Applied to: false-positive (`findings`), patch discard / override-publish
(`patches`), and configuration update (`settings`). The GitLab-backed merge and
ready endpoints may also adopt it so they fail fast with a clear message instead
of after a GitLab round-trip, but they remain secure without it.

### Capability endpoint + UI gating (the UX half)

`GET /repositories/{id}/capabilities` returns the derived booleans:

```json
{ "access_level": 30, "can_review": true, "can_configure": false }
```

The frontend fetches this for the selected repository and uses it to hide or
disable write controls — the merge/ready/false-positive buttons in
`PatchActionButtons` and the Save button on the Settings page — with a tooltip
explaining why. The dashboard and finding views remain fully visible: a
developer who cannot merge can still see exactly what fix Mendra proposes for
their code, which is the useful read-only mode.

## Why not block the dashboard entirely

An alternative is to deny entry to anyone who cannot merge. This is rejected
because the read-only view is valuable on its own: the people who most need to
see a proposed correction — the authors of the vulnerable code — often hold
Reporter or Developer access, below the merge threshold. Gating *entry* would
hide the product's main output from its primary audience. Mendra therefore gates
*actions*, not *visibility*.

## Summary for the thesis

- Mendra does not define its own roles; it reads each user's GitLab access level
  per project and treats GitLab as the sole authority. This follows least
  privilege and avoids a second permission model that could drift from GitLab.
- Actions that are GitLab operations (merge, un-draft) are already enforced for
  free, because Mendra acts with the reviewer's own OAuth token and GitLab
  returns `403` when the user lacks permission. Audit trails name the human, not
  the tool, consistent with the invariant that a person approves every fix.
- Actions that are internal to Mendra (false positive, discard, configuration)
  cannot be enforced by GitLab and are the one place a server-side access check
  is genuinely needed.
- Access level gates *what a user can do*, never *what they can see*: the
  dashboard stays read-only-visible so developers below the merge threshold can
  still review proposed fixes.
