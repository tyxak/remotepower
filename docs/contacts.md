# Internal contact directory

The **Contacts** page (under **Fleet** in the sidebar) is a small, shared
phonebook for your team — the people you call when something breaks: the on-call
network admin, a vendor's support line, the data-centre's remote hands, a
customer's IT contact.

It is separate from the [ticket system](ticket-system.md): contacts
are reference information, not work items, and the page is available whether or
not the ticket system is enabled.

## What's in a contact

| Field | Notes |
| --- | --- |
| **Name** | Required, up to 120 characters. |
| **Role** | e.g. *Network admin*, *On-call*, *Vendor support*. Up to 120 characters. |
| **Company / team** | The organisation or internal team. Up to 120 characters. |
| **Email** | Click to start a message. Up to 200 characters, and the form wants something shaped like an address. |
| **Phone** | Click to dial on a device that supports `tel:` links. Up to 60 characters. |
| **Notes** | Anything else worth remembering, up to 2,000 characters. They show as an ⓘ beside the name. |
| **Portal site** | The site this contact represents (pick it by name). Only used by the [customer portal](customer-portal.md): the contact sees that site's tickets. |
| **Allow customer-portal sign-in** | Lets the contact sign in to the customer portal with a magic link sent to their email. Off by default. |

The directory holds up to 2,000 contacts.

## Using it

- The list is **searchable** (name, role, company, email, phone and notes) and **sortable**
  on every column except Actions. The search runs on the server.
- Everyone who is signed in can view and search the directory; **adding, editing and deleting**
  contacts are admin actions, so the list stays curated.
- Email and phone values render as clickable `mailto:` / `tel:` links.
- The page is not one of the optional modules, so you cannot switch it off in Settings.

Everything is stored on your own server alongside the rest of RemotePower's state —
no external address-book service is involved.

## With multi-tenancy

The contacts belong to the organisation that runs the installation. With tenant isolation on, only users of the default tenant can open or change them. Users of every other tenant are refused.

See also: [Built-in ticket system](ticket-system.md) · [CMDB & documentation](cmdb.md).
