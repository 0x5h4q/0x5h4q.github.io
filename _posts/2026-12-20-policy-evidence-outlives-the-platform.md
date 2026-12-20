---
title: "Policy Evidence That Outlives the Platform"
date: 2026-12-20
categories: [Cloud Security, DevSecOps]
tags: [terraform, hashicorp, hcp-terraform, ci-cd, supply-chain, attestation, verification, kai]
classes: wide
header:
  image: /assets/images/IACGATE/hcp-incident-timeline.png
  teaser: /assets/images/IACGATE/hcp-incident-timeline.png
---

<style>
p {
  text-align: justify;
}
</style>

# Kai: Policy Evidence That Outlives the Platform

## Overview

On December 9, 2026, HashiCorp suspended HCP Terraform (the hosted service you might know as Terraform Cloud) after finding unauthorized access inside it. It came back on December 15 with auto-apply switched off on all runs and workspaces. For Standard and Premium customers, audit log retention was stretched back to November 26, but only until December 28. After that it goes back to the normal 14 days.

Alright so I need you to hold on that last detail for a second.

Say you had a Terraform run in October and needed its audit trail in mid-December. A suspended platform cannot hand you what it no longer keeps.

That is the angle I am getting at. This post is not about whether HashiCorp messed up. It is about a question every team using a hosted policy check should be able to answer.

**If the platform goes offline, rotates its logs, or just forgets, can you still prove what passed?**

I am building **Kai**, an open-source policy gate for Terraform and OpenTofu plans. Below is what the public record says, what the incident changed in my design, and what Kai actually does today.

If you are just joining, this is the third post in the Kai series. In [the first one]({% post_url 2026-12-13-policy-as-code-gate %}) I introduced the gate, why I am building it when scanners already exist, and the Rego trap that got me. In [the second]({% post_url 2026-12-17-my-policy-passed-everything %}) I broke my own policy with one edit and mapped three ways a gate can fail open. You do not need either to follow this one, but they explain where Kai is coming from.

(The short version, up front: **Kai would not have prevented this incident.**)

## 1. What HashiCorp confirmed

The main source is HashiCorp's security bulletin HCSEC-2026-64, published December 7 and last updated December 17, 2026. Here is the timeline it gives:

| Date | What HashiCorp reported |
|------|-------------------------|
| Dec 5 | Detected malicious activity affecting its internal CI systems, resulting in exposure of internal automation credentials. |
| Dec 7 | Published the bulletin with five indicators of compromise. Restricted new software releases and advised customers to review logs, pin dependencies with lock files, use official channels, and temporarily avoid automated upgrades. |
| Dec 8 | Said the Signore1 signing key review was complete with no evidence the key was compromised or exfiltrated. Review of release signing from December 4 through 8 found no unauthorized successful signing. |
| Dec 9 | Identified unauthorized access within HCP Terraform and suspended the service. Self-managed Vault, Terraform, Packer, Boundary, Consul, and Nomad were declared out of scope. |
| Dec 11 | Said a small subset of customers was impacted and notified directly. |
| Dec 15 | Fully restored HCP Terraform. Disabled auto-apply on all runs and workspaces. Extended audit log retention back to November 26 (expiring December 28). Rotated cloud, internal service, source control, and cryptographic credentials. Rebuilt hosting and deployment infrastructure and removed all bots from the HashiCorp GitHub organization. Said release-signing review from December 4 through 12 found no unauthorized successful signing, and 16 official release channels showed no evidence of tampering. |
| Dec 17 | Said the investigation into HCP Terraform customer data access was complete. Found no evidence customer data within HCP Terraform was accessed through a compromise of the platform or its cryptographic systems. Said a small subset of customer API tokens were potentially misused within the scope of their existing permissions. |

Read the December 17 line carefully, because it is narrow. It does not say nobody accessed customer data. A valid API token can read whatever its owner is allowed to read, so "within existing permissions" still counts as access. HashiCorp also said it could not at first rule out a link between the CI activity and the token misuse, which is why it suspended the service. And HCP Terraform does not store raw customer API tokens. They are generated in memory, handed to the user, and kept only as one-way HMAC-SHA512 hashes.

What HashiCorp has not said: how the CI access was obtained, how the customer API tokens were obtained, how many customers were affected, or whether the two are connected.

## 2. What researchers reported about the CI side

Aikido Security and StepSecurity published technical details based on run logs and GitHub metadata. **These are researcher findings, not HashiCorp's own account.** I am keeping them separate on purpose.

They reported that two long-lived HashiCorp GitHub bot accounts pushed credential-stealing workflows to 12 repositories, including Vault, Consul, Packer, the developer portal, and several Terraform providers. The workflows had boring names like `docs-check` and `docs-link-check`. Where branch workflows could not reach secrets, the accounts opened pull requests so the repo's own test jobs would run the payload. Some payloads tried to send secrets, tokens, runner environment variables, and cloud OIDC tokens to outside addresses, artifacts, or public job logs, sometimes base64 or hex encoded.

Some of it failed. HashiCorp's CI Vault refused connections from GitHub-hosted runners. GitHub held some suspicious workflows for approval. Jobs aimed at self-hosted runners were cancelled.

One mismatch is worth keeping straight.

The researcher reporting said some of the credentials looked like release keys and signing-service client credentials. HashiCorp's own review found no evidence the Signore1 signing key was compromised or exfiltrated, and no unauthorized successful release signing from December 4 through 12. So do not turn that into "the signing key was stolen." Nobody has confirmed that.

## 3. Lesson 1: your evidence should outlive the platform

So manchester united going up against arsenal yeah? (Ggs at 8 mins😭) 

If the referee's notebook is the only record of the score and the stadium locks up, you are left with your memory. A signed copy of that notebook in your own bag is still proof after everyone goes home.

A lot of policy checks work like that notebook right now. The verdict lives inside the hosted platform. Its run history, dashboard, audit log. That is fine until the platform is suspended, the retention window rolls over, or your access changes. During this incident HCP Terraform was down for **six** days, and the extended audit trail starts at November 26 and disappears again on December 28.

That is the design problem behind Kai's planned evidence layer. This is the shape I am aiming for:

```
tfplan -> plan.json -> Rego policy bundle -> verdict
      -> signed attestation bundle (in-toto statement + DSSE + keyless signature)
      -> stored in your artifact storage
      -> verified offline before apply
```

![Where does your proof live? Borrowed proof sits inside a hosted platform and goes with it when it is suspended. Portable proof is a signed attestation in your own storage, verified offline against the exact plan, then applied only if it passes](/assets/images/IACGATE/kai-evidence-outlives-platform.png)

The signed attestation records which exact plan bytes were checked, which policy bundle and engine versions produced the verdict, and which CI identity signed it. It stores hashes, verdicts, policy digests, coverage, resource addresses, and safe messages. It never stores raw `tfplan` or `plan.json` contents because plan files can contain secret values.

Verification is designed to work offline, against the plan you hold and the identity you pin. You should not need HashiCorp's servers or any vendor's, to answer _"what passed?"_

NOTE!!!

To be clear about where things stand currently: **the attestation layer is planned, not shipped.** What exists today is the policy engine, covered in section 6.

## 4. Lesson 2: CI identity is the perimeter

OKay so a notary stamp tells you which notary stamped the paper. It does not tell you the notary read it properly, or that nobody broke into the notary's office.

The reported attack did not need a Terraform zero-day. It used trusted accounts with write access. That is the boundary a signature cannot erase. A signed attestation can prove:

- which identity signed it
- which exact plan bytes it checked
- which policy bundle and engine versions produced the verdict

It cannot prove the runner was clean, the signer was honest, the policies were complete, or the infrastructure is safe.

So the controls around the signature matter as much as the signature. Kai's planned verifier pins the workflow identity and the OIDC issuer, and only attestations from the protected main branch can be apply-eligible. Pull request attestations never qualify. The evaluation job and the signing job are separate, permissions are least-privilege, and no long-lived signing keys sit in CI. The policy bundle digest gets checked against an approved list.

Even with all of that, a compromised workflow on the protected branch can still sign a bad verdict. SLSA Build L3 style isolation is the later step that shrinks that window. The threat model says this plainly instead of pretending a signature means the runner was trustworthy.

## 5. Lesson 3: "within existing permissions"

The most useful phrase in the December 17 update is "within the scope of their existing permissions."

Think of a stolen badge. It opens exactly the doors it was issued for and the door reader sees nothing wrong. Authentication passes. Authorization passes. That is the blind spot. A policy gate judges what a plan will change. It cannot tell whether the person asking for the change is honest.

So least privilege and a small blast radius still matter next to any policy layer. For Kai, the planned controls are simple: the evaluation job holds no cloud credentials, runs with network egress denied, and should not keep plan contents around. The honest limit stays: if an attacker controls the process that reads the plan, they can read the plan. Isolation and least privilege reduce the damage. They do not make a compromised runner safe.

## 6. What Kai actually does today

Phase 0 and Phase 1 only.

- One Rego policy for effective S3 exposure. It joins the bucket with its public access block, bucket ACL, bucket policy, and the account-level public access block, instead of trusting any single setting.
- 19 OPA unit tests, including the missing-field and unknown-value edge cases.
- Real Terraform plan JSON fixtures generated offline with mock credentials. The good fixture gives 0 findings. The bad fixture gives 6.
- A threat model covering assets, adversaries, trust boundaries, non-goals, and known limitations.

Not built yet: the Go CLI, Phase 2 unknown-value handling (outcomes Kai cannot verify get blocked by default), Phase 3 signed attestations, Phase 4 offline verification, and Phase 5 the apply gate. A local TerraGoat clone is waiting as a realistic plan corpus for later validation. It is not a benchmark against tools like Checkov, and I have not run Kai against it yet.

Kai is not a CI identity system, not a secret scanner, and not a CSPM. That is exactly why I will not claim it stops an incident like this one. This incident is a design lesson about portable evidence and CI identity. It is not a prevention story.

## Now...the question

The useful question is not "did the scanner say pass?" It is this: **can you prove later which plan passed, which policies ran, and which identity signed the verdict, even if the platform that hosted the check is gone tomorrow?**

That is what I am building toward for Kai. The policy check exists. The proof layer is next.

## Sources

- [HashiCorp security bulletin HCSEC-2026-64](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-17-2026/78844)
- [HashiCorp status page: HCP Terraform incident](https://status.hashicorp.com/incidents/01M9W3KK98B4ENHPNQQ8FFCM7A)
- [Aikido Security: Stolen HashiCorp release keys put Terraform and Vault users at risk](https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk)
- [Aikido Security: HashiCorp suspends HCP Terraform after finding unauthorized access](https://www.aikido.dev/blog/hcp-terraform-unauthorized-access)
- [StepSecurity: Seven Payloads in 80 Minutes, how the HashiCorp CI attacker adapted when their workflows were held](https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline)
- [BleepingComputer: HashiCorp confirms Terraform cloud breach, suspends services](https://www.bleepingcomputer.com/news/security/hashicorp-confirms-terraform-cloud-breach-suspends-services/)
- [Sulat: HashiCorp finishes its HCP Terraform investigation](https://news.sulat.com/2026/12/18/hcp-terraform-investigation)

The repo is public at [0x5h4q/kai](https://github.com/0x5h4q/kai).

Just to put it out there folks, this post is a design reflection and not a disclosure of anything new from HashiCorp.

Until we meet again ;). PS:DUNESDAY was peak ヽ(^。^)ノ

<img src="https://media.giphy.com/media/v1.Y2lkPTc5MGI3NjExNWd5a2xpd3o5cTdobnUxdGJvYWtrazNlaGd3c3htMGppcDBrM29tbiZlcD12MV9naWZzX3NlYXJjaCZjdD1n/0i96Lsj1cdNKXaFVPD/giphy.gif" style="width: 100%; height: auto;" alt="Thor arrives in a flash of lightning">

_Written by 0x5h4q | [0x5h4q.github.io](https://0x5h4q.github.io)_
