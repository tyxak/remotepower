# Links

**Fleet → Links** is a shared bookmark dashboard: a card grid, grouped by
category, of the web UIs and references your team uses, such as router admin
pages, NAS UIs, wikis and vendor portals. Click anywhere on a card to open it in
a new tab. Ctrl-click and middle-click work too.

## What a link holds

| Field | Notes |
|---|---|
| **Title** | Up to 128 characters. |
| **URL** | `http://` or `https://` in lower case, up to 1,024 characters, with no spaces, control characters, quotes or angle brackets. Any other scheme, such as `javascript:` or `ftp:`, is refused. |
| **Category** | Up to 64 characters. Pick an existing one or type a new one. Empty means "Uncategorised", which is always listed last. The other categories are in alphabetical order, ignoring case, each with a count of its links. |
| **Scope** | **External** (public internet) or **Internal** (LAN or VPN only). New links are external. |
| **Description** | Optional, up to 512 characters. Shown under the title and as the tooltip (the tooltip is the full address when there is no description). |

An install holds up to 500 links.

- **Internal** links have a dashed amber border and an **Internal** badge.
  **External** links have a solid accent border and an **External** badge. You
  can tell at a glance whether a link will work from outside the network.
- The filter box matches the title, URL, description and category. The scope
  menu limits the grid to **Internal only** or **External only**.
- The [Dashboard](dashboard.md) shows the links as a compact **Quick links**
  card, which stays hidden while there are none. **Manage →** on the card opens this page.

## Adding and editing

Every signed-in user can see the links. Adding, editing and deleting is
**admin-only** and audited.

- **+ Add link** opens the dialog.
- **Edit mode** adds **Edit** and **Delete** buttons to every card, and stops a
  click from opening the link while you edit. Press **Done editing** when you
  are finished. A deleted link can be brought back for a few seconds: nothing
  reaches the server until that time has passed.
- A card shows the title, the host and path of the address (not the whole address), the scope
  badge and the description.

## API

| Method & path | Purpose |
|---|---|
| `GET /api/links` | List all links and the set of categories |
| `POST /api/links` | Add a link (admin) |
| `PUT /api/links/{id}` | Replace a link. Send every field (admin) |
| `DELETE /api/links/{id}` | Delete a link (admin) |

## With multi-tenancy

The links belong to the organisation that runs the installation. With tenant isolation on, only users of the default tenant can open or change them. Users of every other tenant are refused, and the dashboard shows them no Quick links card.

## See also

- [Knowledge base](knowledge-base.md): longer notes and runbooks.
- [Contacts](contacts.md): the team phonebook.
