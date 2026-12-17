---
title: "My Policy Passed Everything. That Was the Bug."
date: 2026-12-17
categories: [Cloud Security, DevSecOps]
tags: [terraform, opa, rego, conftest, iac, policy-as-code, threat-model, kai]
classes: wide
header:
  image: /assets/images/IACGATE/kai-header.png
  teaser: /assets/images/IACGATE/kai-teaser.png
---

<style>
p {
  text-align: justify;
}
</style>

# Kai: Breaking My Own Gate

## Overview

Last post I built a policy that flags four unsafe S3 public access settings. Red text, four failures, first blood. I was proud of it.

Then I did what I do to everyone else's stuff for a living. I tried to get past it. It took one edit.

This post walks through that edit step by step, in plain English, and what it taught me. It's also where the project gets a name, a threat model and a public repo: **Kai**. [Kai on GitHub](https://github.com/0x5h4q/kai).

If you missed part one, here's all you need: Terraform describes cloud infrastructure as code, and before it changes anything it makes a **plan**. My gate reads that plan and blocks it if something dangerous is in there.

---

## 1. Quick glossary (so nothing below is jargon)

| Word | What it means here |
|------|--------------------|
| **Terraform plan** | A preview of what Terraform is about to create, change or delete. |
| **plan.json** | That preview, written as JSON so a program can read it. |
| **S3 bucket** | A folder in AWS storage. Public by mistake = data leak. |
| **Public access block** | Four AWS settings that block public access through bucket ACLs and bucket policies. They are protection layers, not a guarantee that every possible access path is closed. |
| **Policy (Rego)** | A rule my gate checks. "If X is in the plan, block it." |
| **Fail open** | The gate says pass when it should have said fail. The dangerous mistake. |

---

## 2. The rule that looked fine

Here's the rule from last time, in plain words first: *"Find every public access block in the plan. If any of its four safety settings is turned off, block the plan."*

```rego
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_public_access_block"
	some setting in block_settings
	rc.change.after[setting] == false
	msg := sprintf("%s: %s is false, public access is not fully blocked", [rc.address, setting])
}
```

I made a bad config (settings off) and a good config (settings on). Bad gave 4 failures. Good gave 0. Looks solid.

---

## 3. The one edit that beat it

Think about how an attacker, or just a careless developer, would remove that safety switch.

They don't have to turn the settings off. They can **delete the whole safety block** from the code.

Here's what a plan looks like for a resource that's being deleted:

```json
{
  "address": "aws_s3_bucket_public_access_block.demo",
  "change": {
    "actions": ["delete"],
    "before": { "block_public_acls": true, "...": "..." },
    "after": null
  }
}
```

See `"after": null`? The resource won't exist after the change, so there's no "after" state at all.

Now run my rule on it. It asks: *"is `after.block_public_acls` equal to false?"* But `after` is nothing, so there's nothing to look inside. The answer isn't "no". The answer is **"this question can't be answered"**. In Rego, that means the condition is undefined, the rule produces nothing, and `deny` stays empty.

Empty deny means the plan passes.

```
   Reality:  safety block deleted, one protection layer is gone
   My gate:  0 failures, merge allowed
```

This is the same trap from the KubeCon slide in part one: **undefined is not false.** I wrote a whole post about it and then shipped it in my own rule. ಠ_ಠ

Here's the part that bugs me most. This isn't a weird edge case. Removing protection is exactly what the gate exists to catch.

---

## 4. Why this is worse than no gate

A scanner that doesn't exist makes nobody feel safe. A scanner that passes everything makes everyone feel safe. People stop checking because "the pipeline is green".

That's why fail-open is the worst failure a control can have. Green and wrong looks identical to green and right.

---

## 5. So I stopped writing rules and wrote a threat model

My instinct was to start stacking more rules on top. Bad idea. I didn't know what I was defending yet. So I wrote down three things.

**What am I protecting?** The binary plan (`tfplan`), the `plan.json` made from it, the rules themselves, the verdict, and the identity that signs it.

**Who am I assuming is attacking?** Strong attackers, not lazy ones:
- someone sending a malicious pull request
- a compromised step inside the CI pipeline
- someone who swaps the plan between "checked" and "applied"

**Where can things go wrong?** At every handoff. I count four of them:

![Four trust boundaries in Kai's path from pull request to apply](/assets/images/IACGATE/kai-trust-boundaries.png)

The mental model that made it click for me was a relay race. The baton can be swapped at every handoff. If the gate checks one plan and the pipeline applies a different one, the check was meaningless.

Each red arrow is a place where I stop trusting the incoming file or decision and check it again: review the PR, compare the plan hashes, re-hash and regenerate before evaluation, then verify the signed evidence before applying anything.

Here's the analogy I use for the evidence Kai is designed to produce:

| In a building inspection | In Kai |
|--------------------------|--------|
| The real blueprint | `tfplan`, the binary plan |
| The inspector's photocopy | `plan.json` |
| The building code | the policy rules |
| Approve or reject | the verdict |
| A stamped certificate with the blueprint's serial number | the signed attestation |

The key rule: the certificate must identify **both the blueprint and the photocopy**, and the photocopy must come from that exact blueprint. The binary `tfplan` is what Terraform applies, so its hash has to be in the signed evidence. In Kai's target design, the evaluation job regenerates `plan.json` from that binary instead of trusting a JSON file someone uploaded.

---

## 6. Three ways my gate fails open

Writing the threat model made me list the real gaps, honestly:

1. **Removed protection.** Delete the safety block and `after` is null, so nothing matches. P3 will catch that security regression, and P1 will examine the exposed after-state. (The bug above.)
2. **Missing protection.** A bucket with no safety block at all. The rule looks for a block to complain about, finds none, and stays quiet. P1 will join the bucket with its protection layers instead of waiting for a block to appear.
3. **Unknown values.** Sometimes a plan says "known after apply", meaning it can't tell you the value yet. A naive rule reads "unknown" as "fine". P2 will mark those values unverifiable and fail closed.

There's a fourth thing I haven't covered yet: a bucket can also be exposed through its **bucket policy** or an **ACL**, not just the four switches. P1 will look at those layers together. The real question isn't "is one setting off?" It's "is this bucket effectively public once every layer is combined?"

The new design rule for all of them is simple:

> **A missing control, a deleted protection, or a value I couldn't evaluate must never quietly become a pass.**

---

## 7. What Kai is

Kai is a policy gate for Terraform and OpenTofu plans. It tries to do two things:

- **Check the plan properly**, including what changed and what's still unknown, and fail closed when it can't tell.
- **Leave signed evidence** of what was checked, so the verdict can be verified later instead of just trusted.

Today, only the first S3 check and its fixtures run. The signed evidence and apply gate are design, not shipped features. It sits next to tools like Checkov and Trivy, not instead of them. The README says plainly what works and what doesn't.

---

## 8. The roadmap

```
 plan -> plan.json -> rules -> verdict -> signed evidence -> verify before apply
  done      done     started    next          later              later
```

Next up is the first rule that looks at effective exposure across every layer, with tests built to try to break it. I'm capping v1 at five rules on purpose. I'd rather have five I can prove than twenty I hope work.

---

## What Did We Learn?

## 1. A passing test proves very little
Four failures on the bad config felt like proof. It only proved the rule catches what I thought of. Test what you didn't think of.

## 2. Attack your own control
Same skill as pentesting, pointed inward. If you don't try to bypass your gate, someone else will.

## 3. Missing is not the same as safe
A deleted protection, a missing field and an unknown value all look like "nothing to report". Treat all of them as a problem.

## 4. Write the threat model before the rules
Once I wrote down assets, attackers and handoffs, the gaps were obvious. Before that I was just writing rules.

---

Repo is public. Come watch me get it wrong in the open.

Until we meet again ;)

<img src="https://media.giphy.com/media/v1.Y2lkPTc5MGI3NjExa3c1MzMxMjBjbHY5ODNqejJmbTU0cHZ4em91cGd6emxjNHJ6cXI3cSZlcD12MV9naWZzX3RyZW5kaW5nJmN0PWc/SBZqmjYWhIndi6O4Gf/giphy.gif" style="width: 100%; height: auto;" alt="you shall not pass">

_Written by 0x5h4q | [0x5h4q.github.io](https://0x5h4q.github.io)_
