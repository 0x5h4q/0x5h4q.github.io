---
title: "I Built a Gate That Blocks Bad Infra Before It Ships"
date: 2026-12-13
categories: [Cloud Security, DevSecOps]
tags: [terraform, opa, rego, conftest, iac, policy-as-code]
classes: wide
header:
  image: /assets/images/IACGATE/header.png
  teaser: /assets/images/IACGATE/header.png
---

<style>
p {
  text-align: justify;
}
</style>

# IaC Policy Gate

## Overview

So you know I break things for a living yes?

Pentests, recon, VDPs. And the stuff I keep finding is almost never clever. It's a bucket left open. A security group flung wide. Config that should never have made it to prod.

So I got tired of finding it after the fact and decided to build the thing that catches it before. This post is the first working piece.

So voila I give you, Kai. A policy-as-code gate that reads a Terraform plan, runs my rules against it, and blocks anything that fails. No cloud account, runs anywhere, and it already nukes a public S3 bucket four ways ;).

Learned the moving parts from [Ned in the Cloud](https://nedinthecloud.com)'s Terraform video and a KubeCon OPA talk, then wired them into something of my own.

---

## 1. Why build it when scanners exist

Checkov, tfsec, Terrascan already do this. Fair question.

Two answers. One, I don't actually understand a thing until I've built it, so running someone's binary teaches me nothing. Two, I want an angle they don't lead with: proof. Not just "blocked," but a signed receipt of what got checked and why. That part comes later. First the gate.

---

## 2. Just enough Terraform

I didn't need to become a Terraform guy. I needed exactly one thing out of it: a plan, as JSON.

That's the whole mental model. Write resources in HCL, run `terraform plan`, then dump that plan as JSON. My policies read the JSON. They never look at the `.tf` at all.

![ned-terraform](/assets/images/IACGATE/ned-terraform.png)
*Resource blocks in HCL. From [Ned in the Cloud](https://nedinthecloud.com)'s Terraform video, where a lot of this clicked for me.*

```bash
terraform plan -out tfplan
terraform show -json tfplan > plan.json
```

Then I built a bucket that's begging to leak, on purpose:

```hcl
resource "aws_s3_bucket_public_access_block" "public_demo" {
  bucket                  = aws_s3_bucket.public_demo.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
```

A couple of `skip_*` flags on the AWS provider and `plan` runs with zero credentials. No account, no risk. Just the JSON.

![plan-json](/assets/images/IACGATE/plan-json.png)

---

## 3. The Rego trap that got me

Engine is OPA, language is Rego. The syntax annoyed me at first won't lie. Then one KubeCon slide flipped it and I realised I wasn't in the wrong. The syntax had changed in the new version released. Classic ×_×

The slide asked: what's wrong with this policy?

![fail-open-slide](/assets/images/IACGATE/fail-open-slide.png)
*From a KubeCon / CloudNativeCon North America 2026 OPA talk.*

```rego
package app

deny if not endswith(input.email, "@example.com")
```

Supposed to deny any email that isn't `@example.com`. Send `john@foo.com`, it denies. Good. Send `{}` with no email, and... it passes.

Why? No `input.email` means `endswith(...)` is **undefined**, not false. The rule just produces nothing and the bad input strolls right past. sigh ಠ_ಠ

This is the fail-open trap, and it's worse than no control at all, because it looks like it's guarding the door while it's holding it open. Lesson, in big letters: **undefined is not false.** Write your policies so missing data is a violation, not a free pass.

---

## 4. The gate, end to end

```
   main.tf
      |
      v
 terraform plan -out tfplan
      |
      v
 terraform show -json  ->  plan.json
      |
      v
 conftest + OPA  (my Rego rules)
      |
      +--> pass -> merge allowed
      |
      +--> fail -> blocked, violations printed
```

None of this touches HashiCorp's hosted platform. Given the week they're having, good place to be. Just the CLI and a JSON file.

---

## 5. Policy one

Going in, my "hmmm" moment was "how do I write a policy for a thing I barely know?" Turns out it's embarrassingly simple. A plan is just JSON. A Rego rule is just filtering JSON. Loop the data, keep what matches, flag the bad.

```rego
package main

block_settings := [
	"block_public_acls",
	"block_public_policy",
	"ignore_public_acls",
	"restrict_public_buckets",
]

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_public_access_block"
	some setting in block_settings
	rc.change.after[setting] == false
	msg := sprintf("%s: %s is false, public access is not fully blocked", [rc.address, setting])
}
```

Point Conftest at the plan:

```bash
conftest test terraform/sample/plan.json -p policies
```

And it works:

```
FAIL - block_public_acls is false, public access is not fully blocked
FAIL - block_public_policy is false, public access is not fully blocked
FAIL - ignore_public_acls is false, public access is not fully blocked
FAIL - restrict_public_buckets is false, public access is not fully blocked

4 tests, 0 passed, 0 warnings, 4 failures, 0 exceptions
```

![conftest-fail](/assets/images/IACGATE/conftest-fail.png)

That red is the whole point. Plan went in, my rule read it, the bad bucket got blocked four ways ✅️. 

first policy, first blood (ง •̀_•́)ง

---

## 6. Where it's going

Right now it catches. Next it proves.

I'm building toward signed, verifiable evidence for every run, in the in-toto attestation format, so the gate doesn't just say "blocked," it drops a tamper-evident record of what got checked, which policy versions ran, and the verdict. SLSA-style provenance, but for policy decisions on infra. That's the part that makes this mine and not scanner number four.

After that: more rules (unencrypted storage, open security groups), a good-config test so it proves it passes clean infra too, and a GitHub Actions workflow so it kills a bad PR on its own.

And ofcourse...TERRAGOAT!!!!

Running against a set of predefined policies with real world scenarios is the best way to test and work on kai even more.
---

## What Did We Learn?

## 1. A plan is just JSON
The scary part of policy-as-code dies the moment you realize your rules read the plan JSON, not the HCL. Navigate JSON, write the rule. Done.

## 2. Undefined is not false
The one Rego lesson that matters. Missing input doesn't fail a check, it skips it, and your deny can fail open without a single error. Treat absent data as a violation.

## 3. Build the thing that catches what you keep finding
Best way to really get a bug class is to build the control that stops it. Offense and defense are the same coin.

## 4. "Blocked" is cheap, proof isn't
Anyone can print a pass/fail. The thing worth building is evidence you can hand an auditor months later.

---

one bucket down, a whole cloud of misconfigs to go ಠ_ಠ

SAYONARAAA!!!

<img src="https://media.giphy.com/media/v1.Y2lkPTc5MGI3NjExaHZqZXMzamI0emhiMmxhcnA1azk2YndjZ2UzMWQ2dmpqZXA4aXJ6dSZlcD12MV9naWZzX3NlYXJjaCZjdD1n/VbhG6l7WHk8LuX68EF/giphy.gif" style="width: 100%; height: auto;" alt="you shall not pass">

_Written by 0x5h4q | [0x5h4q.github.io](https://0x5h4q.github.io)_
