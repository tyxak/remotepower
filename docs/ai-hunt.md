# AI hunt

The **AI hunt** gives a language model the log lines of your hosts, on a timer, and asks it for signs of an attack. What it finds raises an alert, and, when you choose, the attacking address is blocked.

It finds things no rule was written for. It can also be wrong, so read the log lines under a finding before you act on it.

## Turn it on

The hunt is off by default.

1. Open **Settings → AI assistant → Privacy** and switch on **Send journal / log content**. Without it, no log line leaves the server and the hunt does not run.
2. Open **Security → Threat Intel → AI hunt**.
3. Pick a **Model provider**, tick **Run the AI hunt** and save.

The hunt runs under `remotepower-scheduler`. The page says so when the scheduler is not active.

## Choose the model

| Provider | What it uses | What you give it |
|---|---|---|
| The AI assistant's provider | The provider, model and key under **Settings → AI assistant** | Nothing more. A model name here replaces the assistant's for the hunt. |
| Claude (Anthropic API) | Claude, through the Anthropic API | An API key, unless the assistant already uses Anthropic. API calls are billed by Anthropic. |
| Local model | Ollama, LocalAI or another OpenAI-compatible server | Its address and the model name. Nothing leaves your network. |

## What it reads

For one host at a time: its journal, the lines your [log watch rules](log-watch.md) collected, and the latest sweep of `/var/log`. The hunt asks the host for a new sweep when the stored one is older than the interval. The lines of one run are shared between the logs, so one noisy log does not fill it. Inside a log, half the share goes to lines with a warning word and half to lines without one, the rarest first, so a quiet request that worked can reach the model. The hunt does not read your alerts. Addresses that Threat Intel already holds for the host are named to the model as known, and their warning lines are sent only when there is room. A Linux agent from 8.0.4 always puts up to eight web access logs in the sweep; the sweep looks at files directly under `/var/log` and one folder down that changed in the last day.

- A line is sent once. A run with no new lines makes no model call.
- A run sends at most 220 lines, the suspicious ones first.
- Passwords, tokens and keys are removed, and every address is swapped for a placeholder before the lines are sent. Host names follow your privacy switches.

**Read each host every (minutes)** is the run timer. **Model calls per day at most** is the budget: when it is used up, the hunt waits for the next day. **Hosts to read** narrows it to the hosts you tick.

## Findings and alerts

A finding has a severity, a title, a reason, the addresses involved and the log lines it rests on. The model points at lines by number, so those lines are real lines of your host. A finding that points at no real line is dropped.

**Alert from severity** sets what raises an alert. The alert behaves as any other: you can acknowledge it, mute it, route it to a channel and let [AI triage](ai.md) look at it.

## Blocking addresses

Blocking is off by default. When you switch it on, an address is blocked only when all of this holds:

- the finding is at least **Block from severity** (high or critical);
- the address stands in one of the finding's log lines;
- it is a public address, not one of your hosts, not on the Threat Intel never-block list and not on the hunt's ignore list;
- with **Block only an address that Threat Intel also knows as hostile** ticked (the default), Threat Intel scored it 75 or more, or saw it attack in the last 14 days.

Keep that last box ticked. Whoever attacks you writes part of your logs, and could write a line that makes a model blame an innocent address.

**Block for (hours)** sets how long a block lasts. Host blocks are lifted when the time runs out, and show on the Threat Intel **Active blocks** tab. **Addresses per run at most** caps what one run can do.

### Cloudflare

A host behind Cloudflare never sees the visitor's address in its packets, so a rule in its own firewall stops nothing. Block those at Cloudflare's edge:

1. On **Threat Intel → Settings**, set up the **Edge blocklist** with a token that can edit lists, and your account id. See [Edge sources: Cloudflare](edge-sources.md#edge-blocklist).
2. In Cloudflare, add one custom rule with the action **Block** and the expression `(ip.src in $remotepower_blocklist)`. Use your list's name if you changed it. RemotePower never creates or edits a rule.
3. On the AI hunt tab, set **Block where**.

| Block where | Effect |
|---|---|
| Automatic | Cloudflare for a web host whose logs show that visitors arrive through a proxy, the host firewall for the rest. |
| Host firewall | A drop rule on the host the finding is about. Linux agent only. |
| Cloudflare edge | The address goes on your Cloudflare list, which covers your zone. |
| Both | Both of the above. |

## Clearing

**Dismiss** on a finding removes it and closes its alert. **Clear all** does the same for every finding, and **Clear** empties the debug log. The lines behind a dismissed finding stay marked as read, so it is not raised again from them. A block stays until it expires; **Ignore** on the address lifts it.

## Where it shows in Threat Intel

An address from a finding is in the **Attackers** table, marked **AI hunt** with the title of the finding, beside what the host's sensors saw. **Block**, **Ban** and **Ignore** work there as on any row. A row only the hunt saw has no reputation score and is never reported or put on the Cloudflare list because of the hunt alone. The hunt's blocks are in **Active blocks**, with **AI hunt** under *Blocked by*; **Unblock** lifts them, and they expire by themselves.

## Ignoring addresses

Write addresses and networks, one to a line, under **Addresses and networks to ignore**. The hunt never blocks them, and does not report a finding that is only about them. The **Ignore** button next to an address in a finding adds it to the list and lifts what the hunt had blocked for it.

The Threat Intel never-block list protects its addresses from the hunt too.

## Debug log

The **Debug log** card under the settings lists what each run did, newest first: why it could not run, which host it read, how many lines it sent, the prompt and the model's answer, how many findings held up and what was blocked or why not. It keeps the last 40 entries, with the lines sent and held for each log. The three newest entries keep the whole prompt, older ones its first 3,000 characters, and the answer is cut at 3,000. Only the platform operator sees it. The prompt holds log lines of your hosts, with addresses swapped for placeholders.

The **Filter hosts** box above the host list narrows a long list. Hosts you ticked stay ticked while they are filtered away.

## Who can change it

The platform operator changes the settings. Everyone else sees the findings for the hosts they can see.
