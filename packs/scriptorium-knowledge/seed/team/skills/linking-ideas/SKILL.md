---
name: linking-ideas
description: Links cards and zettel by how one supports, contradicts or continues another. Use when writing a card or a zettel, or when changing the stage of a card. Not for ordinary references between documents.
---
# Linking ideas

- One idea per file: `ord new zettel "<title>"` or `ord new card "<title>"`.
- Name the relation in the link: `[[bb:supports::scr://...]]`, `[[bb:contradicts::scr://...]]` or `[[zk:continues::scr://...]]`.
- `stage` on a card is `open`, `accepted` or `refuted`. The graph shows it as `bb:status`.

Example, in the section `## Support` of a card:

    Three importers lost cents this way, see [[bb:supports::scr://team/card/01K3Z...]].
