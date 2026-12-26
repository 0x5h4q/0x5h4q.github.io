---
title: "The Pass That Checked Nothing"
date: 2026-12-26
categories: [Cloud Security, DevSecOps]
tags: [terraform, opa, rego, conftest, iac, policy-as-code, unknowns, coverage-guard, kai]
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

# Kai: The Pass That Checked Nothing

## Overview

In [my last build post]({% post_url 2026-12-17-my-policy-passed-everything %}) I broke my own gate because a rule asked a question the plan could not answer. It got nothing back and treated that as a pass.

That lesson was "undefined is not false."

Since then I merged two more pieces of Kai:

- **P2**, which catches security values Terraform does not know yet.
- **P5**, the coverage guard, which checks whether a policy actually looked at the resources it was supposed to check.

Both solve the same problem. A green check only means something if the check could see what it claimed to see.

The short version: **an empty list of findings is useful only when the check ran. A missing or broken output is an error.**

If you are new here, this is the fourth post in the Kai series. [The first]({% post_url 2026-12-13-policy-as-code-gate %}) introduced the gate, [the second]({% post_url 2026-12-17-my-policy-passed-everything %}) broke my own policy, and [the third]({% post_url 2026-12-20-policy-evidence-outlives-the-platform %}) asked what proof survives when a platform goes offline.

## 1. Terraform can say "I don't know yet"

Some values are not available until Terraform talks to AWS. The plan marks them as unknown. For example, it might know the EBS volume exists, while its `encrypted` value is still unknown:

```json
"after_unknown": {
  "encrypted": true,
  "id": true
}
```

A simple policy looks for `encrypted: false`. It does not find that. It finds nothing at all, so it stays quiet and the plan looks safe.

But the value was never `false`. It was also never `true`. It was unknown.

P2 looks for that. It keeps a list of security-relevant fields, such as IAM and S3 policy documents, public access settings, S3 ACLs, security group ingress, and encryption flags. If one of those fields is unknown, P2 reports the resource as **unverifiable**.

In my bad fixture, two resources are unverifiable: an EBS volume with unknown encryption and an IAM policy whose document is unknown. The good fixture passes.

P2 has two modes:

- **Protected mode**, the default: unverifiable results block.
- **Warn mode**: the result is still `unverifiable`, not `pass`, but CI may continue.

A warning is not a verified pass. It is a choice by the caller to keep going anyway.

P2 checks replacements that include a create action, in both action orders. P3 will handle security regressions across changes, including deletes. P2 only checks the fields on its list. It does not prove that a field exists or that a known value is safe. The mode setting also lives in policy data, so the future CLI must include it in the signed bundle, or someone could switch protected mode to warn.

## 2. The check that checked nothing

Imagine a teacher collecting exam papers. An empty list of failures could mean every student passed. Or it could mean nobody handed in a paper. The list looks the same.

A policy has the same problem. An empty `deny` set can mean:

1. The policy checked the resources and found nothing wrong.
2. The policy checked nothing at all.

If a gate only interprets the zero finding count, both cases look like a pass. That is a limitation of reading zero findings without evidence, not a bug in Conftest.

P5 (`kai.meta.coverage_guard`) closes that gap. It uses an independent checklist, `policies/inventory.json`, which declares what each policy is expected to check. The checklist is not built from the policy code, so a broken policy cannot mark its own homework.

P1 and P2 report an `evaluated` set from the functions that actually run their checks. P5 compares that set with the plan resources inside the checklist. If a resource should have been checked and was not, P5 reports a `coverage_gap`. If a policy checks something outside the checklist, that is an error too.

The checklist itself must be valid. Missing, empty, duplicated, incomplete, or unknown entries fail closed. P5 also has a fixed required package list, so dropping P1 or P2 from the checklist is an error, not a pass.

The edge cases follow the same rule:

- An empty plan fails when changes are expected.
- `expect_changes: false` allows an empty plan, but the result is a warning, not a verified pass.
- Plans with replacements are covered in both action orders.
- The verdict and the CI decision are separate. Protected mode can block an `unverifiable` result, while warn mode reports the same verdict and lets CI continue.

P5 does not repeat P1 or P2 findings. The combined bad fixture still has 8 failures: 6 from P1 and 2 from P2. The combined good fixtures pass all three namespaces:

![Conftest running P1, P2 and P5 on the good fixtures: 14 tests, 14 passed, 0 warnings, 0 failures](/assets/images/IACGATE/kai-p5-good-fixtures.jpg)

*Conftest runs all three policy namespaces on the good fixtures: 14 tests, 14 passed.*

## 3. Then the review found two more passes

The first version of P5 passed its tests. Then an independent review found two more false passes.

### A malformed plan entry

Adding an empty object to `resource_changes` still passed. It matched no policy type, so P5 ignored it. A plan with no `resource_changes` field could also come back as "not applicable" when empty plans were allowed.

The fix was structural validation before coverage logic:

- The plan must be a JSON object with a supported format version.
- `resource_changes` must exist and be an array.
- Each entry needs a non-empty address and type, plus a change object with a non-empty actions list.

This is structural validation, not full Terraform schema validation. It checks the container and the fields Kai relies on so malformed entries cannot be skipped by scope matching. Missing or malformed entries are errors, whether or not a policy would have checked them. Only a valid, explicitly present empty array counts as an allowed empty plan.

![Conftest failing on the malformed resource fixture with a P5 coverage error: plan contains a malformed resource_change entry](/assets/images/IACGATE/kai-p5-malformed-resource.jpg)

*Conftest rejects the malformed-resource fixture with a P5 structural validation error.*

### A missing output rule

The independent review removed P1's `deny` rule from a temporary copy. The bad S3 fixture still had six internal findings, but Conftest saw no denials. P5 reported pass.

That one was worse. I had checked that the policy reported what it evaluated, but not that it reported its findings. If the rule that reports violations is gone, the result looks like zero findings.

P5 now requires every policy to produce valid outputs for `evaluated`, `deny`, `warn`, and `unverifiable`. Missing or malformed outputs are errors, never zero.

| What the policy produced | What it means |
|---|---|
| Valid empty `deny`, valid `evaluated` evidence, and complete expected coverage | The check ran and found no violations |
| A missing or malformed `deny` set | The reporting mechanism is broken, so this is an error |

A valid empty set alone does not prove the check ran. It has to come with valid evaluation evidence and complete expected coverage. P1 now exposes empty `warn` and `unverifiable` sets so it follows the same output contract as P2.

I tested both fixes through Conftest and through the policy's own summary output. Malformed entries, missing `resource_changes`, missing inventory, missing policy packages, and missing output rules all fail closed now. Before these fixes, the suite was already at 96.52% line coverage. After adding the new tests and checks, it is at 96.70% with 85 OPA tests.

![OPA test run showing 85/85 passing and coverage output showing 1701 covered lines, 58 not covered lines, and 96.70% coverage](/assets/images/IACGATE/kai-p5-coverage.jpg)

*The post-fix test run: 85/85 passing and 96.70% line coverage.*

### Why high line coverage didn't stop the false passes

Line coverage shows which lines of policy code the tests executed. It does not show whether the tests tried a malformed plan entry, or a runtime bundle with a required output missing, or whether the code forced those cases into errors.

The first version of P5 had 96.52% line coverage because the tests exercised the coverage logic it already had. The untested parts were the assumptions the review attacked: that every resource entry was well formed, and that a policy with no findings had actually produced a valid `deny` set.

Coverage shows the tests ran the code. It does not show the code will fail closed on the inputs nobody thought to write. That is why mutation testing comes next.

## 4. What still does not work

Conftest only runs the namespaces and data files you pass it. Leave out `--namespace kai.meta.coverage_guard` and P5 does not run at all. A coverage gap can pass. Run P5 without `inventory.json` and it fails closed, but the caller still has to remember both flags.

Rego cannot fix that alone. The planned `kai eval` CLI must load and run the complete bundle: every required policy namespace, the inventory, and policy configuration data. It must fail closed when a required piece is missing, and it must not depend on the user remembering flags.

Other limits:

- P5 trusts each policy's reported `evaluated` set. It catches accidental broken or partial evaluation, not a policy written to lie. Mutation testing, review, and signed bundles still matter.
- `conftest test` exits 1 on P5 errors. The future CLI must map P5 errors to exit 2.
- The CLI, signing, offline verification, and apply gate are planned, not shipped. P1, P2, and P5 are the policy engine only.
- TerraGoat is still waiting as a later corpus for real plans. It is not a benchmark against Checkov, and I have not run Kai against it yet.

## 5. Where Kai is now

Merged on `master`: P1, P2, P5, their real and synthetic fixtures, 85 passing OPA tests, and 96.70% line coverage.

Still planned: coverage floor and mutation testing, `kai eval`, signing and verification, the apply gate, P3, P4, and Terraform/OpenTofu parity.

Repo is public at [0x5h4q/kai](https://github.com/0x5h4q/kai).

## What did we learn?

1. **Unknown is not false.** A value Terraform has not learned yet is not automatically safe.
2. **Green means nothing until you know what ran.** A check that looked at nothing looks exactly like a check that passed.
3. **A missing output is not zero.** Zero findings is useful only when the finding output, evaluation evidence, and expected coverage all line up.
4. **Line coverage is not proof of failure behavior.** It shows the tests ran the code, not that the code fails closed on inputs nobody thought to write.
5. **The guard needs an independent checklist.** A policy should not grade its own coverage.
6. **The caller cannot be the security boundary.** If the gate only runs when someone remembers the right flags, it is not a gate yet.

A policy gate that checks itself is useful. A policy gate that runs the full bundle by default is the only kind I would trust in CI.

Merry Christmas! May your gates fail closed and your production stay boring.

Until we meet again ;)

<img src="https://media.giphy.com/media/v1.Y2lkPTc5MGI3NjExNWZmdjd1ZHYzNzZqdHBveW8xdHgxamh4cWRzOXdscmFjemxmYnVoYyZlcD12MV9naWZzX3RyZW5kaW5nJmN0PWc/GbAZ5iJC9dYIMjZ2m7/giphy.gif" style="width: 100%; height: auto;" alt="Santa Claus dancing in sunglasses">

_Written by 0x5h4q | [0x5h4q.github.io](https://0x5h4q.github.io)
