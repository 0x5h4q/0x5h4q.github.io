---
title: "Policy Evidence That Outlives the Platform"
date: 2026-12-20
categories: [Cloud Security, DevSecOps]
tags: [terraform, hashicorp, hcp-terraform, ci-cd, supply-chain, attestation, verification, kai]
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

# Kai: Policy Evidence That Outlives the Platform

## Overview

On December 9, 2026, HashiCorp suspended HCP Terraform (the hosted service previously called Terraform Cloud) after finding unauthorized access inside it. The service came back on December 15 with auto-apply turned off on all runs and workspaces. For Standard and Premium customers, audit log retention was extended back to November 26, and only until December 28, before returning to the normal 14 days.

Pause on that last detail. If you had a Terraform run in October and needed its audit trail in mid-December, a suspended platform cannot hand back what it did not keep.

That is the angle I want to write about. This post is not about whether HashiCorp made a mistake. It is about a question every team that relies on a hosted policy check should be able to answer: when the platform goes offline, rotates its logs, or simply forgets, can you still prove what passed?

I am building Kai, an open-source policy gate for Terraform and OpenTofu plans. Below is what the public record says, what the incident changed about my design, and what Kai actually has built today. The short version first: **Kai would not have prevented this incident.**

## 1. What HashiCorp confirmed

The primary source is HashiCorp's security bulletin HCSEC-2026-64, published December 7 and last updated December 17, 2026. The timeline it gives:

| Date | What HashiCorp reported |
|------|-------------------------|
| Dec 5 | Detected malicious activity affecting its internal CI systems, resulting in exposure of internal automation credentials. |
| Dec 7 | Published the bulletin with five indicators of compromise. Restricted new software releases and advised customers to review logs, pin dependencies with lock files, use official channels, and temporarily avoid automated upgrades. |
| Dec 8 | Said the Signore1 signing key review was complete with no evidence the key was compromised or exfiltrated. Review of release signing from December 4 through 8 found no unauthorized successful signing. |
| Dec 9 | Identified unauthorized access within HCP Terraform and suspended the service. Self-managed Vault, Terraform, Packer, Boundary, Consul, and Nomad were declared out of scope. |
| Dec 11 | Said a small subset of customers was impacted and notified directly. |
| Dec 15 | Fully restored HCP Terraform. Disabled auto-apply on all runs and workspaces. Extended audit log retention back to November 26 (expiring December 28). Rotated cloud, internal service, source control, and cryptographic credentials. Rebuilt hosting and deployment infrastructure and removed all bots from the HashiCorp GitHub organization. Said release-signing review from December 4 through 12 found no unauthorized successful signing, and 16 official release channels showed no evidence of tampering. |
| Dec 17 | Said the investigation into HCP Terraform customer data access was complete. Found no evidence customer data within HCP Terraform was accessed through a compromise of the platform or its cryptographic systems. Said a small subset of customer API tokens were potentially misused within the scope of their existing permissions. |

Read the December 17 sentence carefully. It is narrow. It does not say nobody accessed customer data. A valid token can read whatever its owner is allowed to read. HashiCorp said it could not initially rule out a connection between the CI activity and the token misuse, which is why the service was suspended. It also said HCP Terraform does not store raw customer API tokens: they are generated in memory, returned to the user, and kept only as one-way HMAC-SHA512 hashes.

HashiCorp has not said how the CI access was obtained, how the customer API tokens were obtained, how many customers were affected, or whether the two paths are connected.

## 2. What researchers reported about the CI side

Aikido Security and StepSecurity published technical details based on run logs and GitHub metadata. **These are researcher-reported findings, not HashiCorp's own account, and I am separating them for a reason.**

They reported two long-lived HashiCorp GitHub bot accounts were used to push credential-stealing workflows to 12 repositories, including Vault, Consul, Packer, the developer portal, and several Terraform providers. The workflows had routine-looking names such as `docs-check` and `docs-link-check`. Where branch workflows could not reach secrets, the accounts opened pull requests so the repository's own test jobs would run the payload. Some payloads tried to send secrets, tokens, runner environment variables, and cloud OIDC tokens to external addresses, artifacts, or public job logs, sometimes base64 or hex encoded.

Some of those attempts failed. HashiCorp's CI Vault refused connections from GitHub-hosted runners. GitHub held some suspicious workflows for approval. Jobs aimed at self-hosted runners were cancelled.

One discrepancy is worth keeping straight. Researcher reporting said some credential types appeared to include release keys and signing-service client credentials. HashiCorp's later review said it found no evidence the Signore1 signing key was compromised or exfiltrated, and no unauthorized successful release signing from December 4 through 12. So do not merge those into "the signing key was stolen."

## 3. Lesson 1: evidence should outlive the control plane

Think about a referee at a football match. If the referee's notebook is the only record of the score, and the stadium closes, you are left with your memory. A signed copy of the notebook kept in your own locker is still proof after everyone goes home.

Right now, a lot of policy checks work like that notebook. The verdict lives in the hosted platform: its run history, its dashboard, its audit log. That is fine until the platform is suspended, the retention window rolls, or your access changes. During this incident, HCP Terraform was down for six days, and the restored audit trail started at November 26 and disappeared again on December 28.

That is the design problem behind Kai's planned evidence layer. The target shape:

```
tfplan -> plan.json -> Rego policy bundle -> verdict
      -> signed attestation bundle (in-toto statement + DSSE + keyless signature)
      -> stored in your artifact storage
      -> verified offline before apply
```

![Where does your proof live? Borrowed evidence lives inside a hosted control plane; portable evidence is a signed attestation in your own storage, verified offline against the exact tfplan, then applied only if it passes](/assets/images/IACGATE/kai-evidence-outlives-platform.png)

The signed attestation records which exact plan bytes were evaluated, which policy bundle and engine versions produced the verdict, and which CI identity signed it. It stores hashes, verdicts, policy digests, coverage, addresses, and safe messages. It never stores raw `tfplan` or `plan.json` contents, because plan files can contain secret values.

Verification is designed to work offline against the plan you hold and the identity you pin. You do not need HashiCorp's servers, or any vendor's, to answer what passed.

To be clear about state: **the attestation layer is planned, not shipped.** What exists today is the policy engine part only, described in section 6.

## 4. Lesson 2: CI identity is the perimeter

A notary stamp proves which notary stamped the document. It does not prove the notary read it carefully, or that nobody broke into the notary's office.

The reported CI attack did not use a Terraform zero-day. It used trusted accounts with write access. That is the boundary a signature cannot erase. A signed attestation can prove:

- which identity signed it
- which exact plan bytes it evaluated
- which policy bundle and engine versions produced the verdict

It cannot prove that the runner was clean, the signer was honest, the policies are complete, or the infrastructure is safe.

So the design controls around the signature matter as much as the signature itself. Kai's planned verifier pins the workflow identity and OIDC issuer, and only attestations from the protected main branch are apply-eligible. Pull request attestations never qualify. The evaluation job and signing job are separate, permissions are least-privilege, and no long-lived signing keys sit in CI. The policy bundle digest is checked against an approval list.

Even with all of that, a compromised workflow on the protected branch can still sign a bad verdict. SLSA Build L3 style isolation is the later step that narrows that window. The threat model says this plainly instead of pretending a signature means the runner was trustworthy.

## 5. Lesson 3: "within existing permissions"

The most useful phrase in the December 17 update is "within the scope of their existing permissions."

A stolen badge that opens the doors it was issued for looks perfectly valid to the door reader. The authentication passes. The authorization check passes. That is the blind spot. A policy gate judges what a plan will change. It cannot tell whether the person requesting the change is honest.

Least privilege and small blast radius still matter next to any policy layer. For Kai the planned controls are small: the evaluation job holds no cloud credentials, runs with network egress denied, and should not persist plan contents. And the honest limit stays: if an attacker controls the process that reads the plan, they can read the plan. Isolation and least privilege reduce the damage. They do not make a compromised runner safe.

## 6. What Kai actually does today

Phase 0 and Phase 1 only.

- One Rego policy for effective S3 exposure. It joins the bucket with its public access block, bucket ACL, bucket policy, and the account-level public access block, instead of trusting any single setting.
- 19 OPA unit tests, including the missing-field and unknown-value edge cases.
- Real Terraform plan JSON fixtures generated offline with mock credentials. The good fixture gives 0 findings. The bad fixture gives 6.
- A threat model covering assets, adversaries, trust boundaries, non-goals, and known limitations.

Not built yet: the Go CLI, Phase 2 unknown-value handling (unverifiable outcomes that block by default), Phase 3 signed attestations, Phase 4 offline verification, Phase 5 the apply gate. A local TerraGoat clone is waiting as a realistic plan corpus for later validation. It is not a benchmark against Checkov, and I have not run Kai against it yet.

Kai is not a CI identity system, not a secret scanner, and not a CSPM. That is why I will not claim it stops an incident like this one. The incident is a design lesson about portable evidence and CI identity, not a prevention story.

## The question worth keeping

The useful question is not "did the scanner say pass?" It is: **can you prove later which plan passed, which policies ran, and which identity signed the verdict, even if the platform that hosted the check is gone tomorrow?**

That is what I am building toward. The policy check exists. The proof layer is next.

## Sources

- HashiCorp bulletin HCSEC-2026-64: https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-17-2026/78844
- HashiCorp status page for the HCP Terraform incident: https://status.hashicorp.com/incidents/01M9W3KK98B4ENHPNQQ8FFCM7A
- Aikido Security, "Stolen HashiCorp release keys put Terraform and Vault users at risk": https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
- Aikido Security, "HashiCorp suspends HCP Terraform after finding unauthorized access": https://www.aikido.dev/blog/hcp-terraform-unauthorized-access
- StepSecurity, "Seven Payloads in 80 Minutes: How the HashiCorp CI Attacker Adapted When Their Workflows Were Held": https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline
- BleepingComputer, "HashiCorp confirms Terraform cloud breach, suspends services": https://www.bleepingcomputer.com/news/security/hashicorp-confirms-terraform-cloud-breach-suspends-services/
- Sulat, "HashiCorp finishes its HCP Terraform investigation": https://news.sulat.com/2026/12/18/hcp-terraform-investigation

Repo is public at [0x5h4q/kai](https://github.com/0x5h4q/kai). This post is a design reflection, not a disclosure of anything new from HashiCorp.

Until we meet again ;)

<img src="https://media.giphy.com/media/v1.Y2lkPTc5MGI3NjExNWd5a2xpd3o5cTdobnUxdGJvYWtrazNlaGd3c3htMGppcDBrM29tbiZlcD12MV9naWZzX3NlYXJjaCZjdD1n/0i96Lsj1cdNKXaFVPD/giphy.gif" style="width: 100%; height: auto;" alt="Thor arrives in a flash of lightning">

_Written by 0x5h4q | [0x5h4q.github.io](https://0x5h4q.github.io)_
