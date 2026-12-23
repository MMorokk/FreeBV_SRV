# Shared AI help

FreeBV has an AI help panel that answers questions about the open board,
marks parts and nets on it and walks people through measurements. Each
person can use it with their own Anthropic API key, which never touches
your server. As an admin you can also **share AI help with your members**:
your server pays for it with your key, and members get a monthly allowance
of credits plus bonus credits for contributions you approve.

It is off until you turn it on.

## Turning it on

1. Get an API key in the [Anthropic Console](https://console.anthropic.com/)
   (Settings, API keys). A Claude Pro or Max subscription can't be used:
   Anthropic doesn't allow subscription sign-in in other apps. Set a
   spending limit in the Console too; it is your last line of defence.
2. In FreeBV, open **Servers**, pick your server, then **Admin → AI**.
3. Paste the key and enter a code from your authenticator app. A key
   change always needs a fresh code, even if you checked one an hour ago,
   and it is written to the audit log (masked).
4. Pick the models members may use, set the limits below, and switch
   **AI help on**.

Members see "AI help from this server" in the AI panel once their role has
the `ai.use` permission. New servers give it to the reader, uploader and
moderator roles; guests never have it. Take it away from a role in
**Admin → Roles** to keep AI to some people.

## Credits

One credit is **$0.001** of real usage: what Anthropic charges for the
tokens of each answer, at the model's list price. So you always know what
credits cost you.

| Setting | Default | What it does |
| --- | --- | --- |
| Monthly allowance | 1000 ($1) | Credits each member may spend per calendar month (UTC). Spent first. |
| Daily limit | 300 | Credits one member may spend in 24 hours. 0: none. |
| Monthly budget | $20 | The whole server's spending per calendar month. AI stops for everyone when it is reached. |
| Largest request | 150000 tokens | Estimated input size of one turn. |
| Longest conversation | 200 messages | After that a member starts a new one. |
| Photos per conversation | 0 | How many photos a member may add to one conversation, up to 20. 0: none. |
| Turns per minute | 10 | Per member. |
| Turns at once | 1 | Per member. |
| Account age | 0 days | New accounts wait this long before using AI. |
| 18 or older only | on | Members confirm their age once before their first question. |
| Keep conversations | off | Store the text of every turn on the server. Members are told when it is on. |

Usage (tokens, cost, credits) is always logged per turn, because the
limits need it. The conversation text is not kept unless you turn that on.

**Photos** are off until you allow some, because they cost more: every
question sends the conversation's photos again, and a large photo counts as
up to about 4,800 tokens each time. With Claude Sonnet that is about one
cent (10 credits) per photo per question. The photos pass through your
server to Anthropic and are never saved on it, not even with "Keep
conversations" on; the record then says `[photo]`.

**Live answers.** Members see an answer while it is being written. If
someone stops it or closes FreeBV, the server still reads the answer to the
end and charges it in full. A reverse proxy in front of
the server must not buffer `/api/v1/ai/turn/stream`, or answers arrive all
at once.

Anthropic's own rate limits and your Console spending limit still apply on
top; if Anthropic refuses a request, members see that the AI service is
busy or that the server's key isn't working, and nothing is charged. An
answer that breaks off half way costs the member nothing either, but
Anthropic bills what was written, so the server's monthly budget counts it.

## Rewards

Bonus credits reward people who improve the server. They are granted when
a moderator **approves** a submission, never at upload, so spam earns
nothing.

| Reward | Default |
| --- | --- |
| A submission that brings files (a board, a schematic) | 500 |
| Each note in an approved submission | 200 |
| Each reading set | 100 |
| Most reward credits per member per month | 2000 |

If a moderator later takes the published device down, the rewards for the
submissions published into it are taken back. Moderators (`ai.moderate`)
can also give or take credits by hand with a reason, and block someone from
AI. Every change is a row in an append-only ledger that members can read
for their own account; bonus credits can go below zero when a reward is
taken back after it was spent.

Rewards are only granted while AI help is on.

A server plugin can set its own reward rules (`ai.reward`, see
[plugins.md](plugins.md)). It starts from the table above, and the monthly
cap still holds. If it fails, the table's amount is given.

## Extra checks by plugins

A server plugin with `ai.read` can check each question before it goes to
Anthropic and refuse it with a reason (`ai.request.filter`). A refused
question costs nothing. If the plugin fails or can't start, questions are
refused until you fix it or turn it off.

Such a plugin reads the text of members' conversations, and can keep it in
its own data or write it to its log, also when "Keep conversations" is off.
So `/ai` names these plugins, for apps to show to members, and `/info`
lists `ai.read` among the plugin's permissions. Plugins never get photos or
the server's AI key.

## What the server sends, and what it won't

The server is a FreeBV feature, not a general Claude gateway. For every
turn it:

- uses FreeBV's own system prompt and tool list, built into the server;
  members can't change them or add their own tools;
- accepts only a conversation FreeBV's AI panel makes: text from the
  member, results of FreeBV's board tools, the model's earlier answers and,
  if you allow them, JPEG or PNG photos. No links to pictures, documents or
  other content types;
- uses only the models you allowed.

The board tools still run in the member's FreeBV, on the board they have
open; only the parts and nets the AI looked at, and the member's own
questions, go through your server to Anthropic. Anthropic does not train
on API traffic (Commercial Terms, section B).

## Anthropic's terms, in short

This is a plain reading, not legal advice. Read the
[Commercial Terms](https://www.anthropic.com/legal/commercial-terms) and the
[Usage Policy](https://www.anthropic.com/legal/aup) yourself.

- **You are Anthropic's customer** and answer for how your members use the
  AI on your key.
- **Don't sell credits.** Reselling Anthropic's services needs Anthropic's
  approval, so FreeBV has no way to buy credits. If you want to charge for
  AI, ask Anthropic first.
- **Supported regions.** Anthropic serves only
  [some countries](https://www.anthropic.com/supported-countries). Running
  a server that shares AI elsewhere is your responsibility.
- **Minors.** Anthropic has extra rules for products used by under-18s.
  Keep "18 or older only" on unless you have read and follow them.
- **AI disclosure.** FreeBV labels every answer as coming from AI.

## Turning it off

Switch **AI help** off in **Admin → AI**: every turn stops at once. To
remove the key from the server, clear it there (it needs a code from your
authenticator app). Credits and the ledger are kept, so turning AI back on
later picks up where you left off.
