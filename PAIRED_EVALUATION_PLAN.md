# Paired evidence capture protocol

Prepared on 18 November 2026, protocol version 1. Collection and scoring have not started.

## Source decision

Use fresh controlled loopback captures as the next bounded experiment. Preserve original SSH journal records and original TCP observations from the same run. This is a new controlled replication in the existing environment. It does not supply independent external validation or establish generalisation to other hosts.

The AIT inspection in DATASET_COMPATIBILITY.md found no positive failed-password input in the inspected raw scenario. Other AIT scenarios remain uninspected. CICIDS2017 documents SSH brute force on Tuesday and port scanning on Friday; the advertised downloads include PCAPs and labelled flows. That documentation does not verify an ordered scan-to-SSH episode with matching auth.log evidence for this project. Do not combine those separate attacks into a purported original sequence. [CICIDS2017 publisher](https://www.unb.ca/cic/datasets/ids-2017.html).

UNSW-NB15 advertises packet captures, Bro/Argus outputs, feature tables, and ground truth. Paired SSH authentication logs and our exact target sequence have not been verified. Keep it as an unverified candidate. No new public archive was downloaded for this decision. [UNSW-NB15 publisher](https://research.unsw.edu.au/projects/unsw-nb15-dataset).

## Fixed experiment

The machine-readable definition is evaluation/paired_capture_protocol.json. The accompanying paired_capture_freeze.json records its SHA-256, this plan's SHA-256, and the detector source hashes before collection. A hash records the reviewed version; it does not prevent edits. Any changed input requires a new protocol version and a recorded reason. Retain previous versions and exclude pilot results from scoring.

Keep the existing default rules: SSH five failures in 60 seconds, scan five distinct ports in ten seconds, correlation 120 seconds. The primary outcome is the intent-labelled ordered scan-to-SSH episode. Report source-specific task labels separately so an SSH-only trial can be a correct SSH alert and a false indicator of the complete episode.

One unscored pilot verifies collection and evidence references. Then collect three fresh repetitions of every condition below, in the order listed in the JSON: 18 scored trials total. These repeats characterise local variability and are not 18 independent environments. Do not tune thresholds after seeing scored outcomes.

| Condition | Workload | Scan activity label | SSH activity label | Ordered attack episode label |
| --- | --- | --- | --- | --- |
| scan_then_ssh | Six distinct probe ports, then six rejected passwords | true | true | true |
| ssh_only | Six rejected passwords | false | true | false |
| scan_only | Six distinct probe ports | true | false | false |
| idle | No generated probe or authentication activity | false | false | false |
| ssh_then_scan | Six rejected passwords, then six distinct probe ports | true | true | false |
| authorised_lookalike | Authorised diagnostic probes and deliberate rejected passwords, matching the first condition | false | false | false |

All activity is harmless simulation. The first five labels describe the assigned simulated scenario, rather than a real compromise. The authorised lookalike deliberately tests an observability limit: packet and authentication patterns alone cannot establish intent. Its label is assigned by the experiment plan and must not be changed to agree with detector output.

## Acquisition requirements for the runner

- Restrict every generated connection to IPv4 loopback. Use a fresh loopback source per trial and keep the same source for both steps. Reserve six distinct probe ports; exclude the SSH listener port from that set. Save the actual ports before connections begin.
- Use an isolated temporary SSH listener bound to loopback with DenyUsers=*, a fixed dummy rejected password, and a runtime limit. Do not change the regular SSH service, create working credentials, or enable boot start.
- Produce the six probes within three seconds and the six failures within 30 seconds. Start the second step within five seconds of the first step's completion. Record actual action times rather than assuming the requested timing was met. Treat unexpected action counts or timing as an acquisition failure, retain the evidence, and report it separately from detector misses.
- Record the trial ID, assigned labels, workload parameters, source, target mapping, protocol hash, and UTC start time before generating traffic. Append actual actions and errors as they occur. Use a monotonic clock for elapsed timings.
- Keep each trial's original scoped journal export, normalized authentication events, TCP observations, capture statistics, action log, and source hashes. Journal cursors and packet/observation identities must remain traceable. Do not generate labels by reading detector decisions.
- Apply read-only replay to isolated per-trial databases. Save host-only, network-only, and correlated outputs on the same captured inputs. Repeating replay must not add another copy of an incident.
- Exclude records before/after the recorded trial bounds and unrelated source addresses. Keep a record of the exclusions. SSH SYNs are real network evidence too; preserve them and report them separately from the six probe ports.
- Record capture drops and missing expected action evidence. Preserve failed acquisitions with their reason; never silently replace them with successful trials. The initial pilot can change collection mechanics, but changes to labels, workloads, settings, or scoring require a revised frozen protocol before scored collection.
- Keep private raw evidence in a mode-0700 directory inside the Kali home folder. Export only sanitized summaries to Notion. Restore temporary services and files on success, failure, and interruption.

## Scoring and limits

A sequence-level positive decision requires at least one correlated incident whose evidence belongs to the trial's assigned source and mapped target and to its recorded bounds. Match each decision to at most one trial; additional copies are reported as duplicates. Compute confusion counts for all three methods against the ordered-episode label. Also report SSH-only and scan-only task confusion counts against their separate activity labels. Publish all per-trial decisions, acquisition failures, and undefined denominators.

Use the end of the final required ground-truth step as the event-time reference for online delay. Offline replay runtime is a separate measurement; it cannot establish live detection delay. Late-arrival and deliberately missing-evidence experiments are future protocol versions. Merely reordering a file sorted by the loader does not test late arrivals.

This capture plan supports a repeatable local baseline. External validation, a defensible research gap, and supervisor review remain open. A new capture is still produced by this project in the existing lab; call it a controlled replication when reporting results.

## Completion state and next action

Source triage and protocol preparation are complete. Implement and test the capture runner next, then run the unscored pilot in Kali. Scored capture and evaluation remain open. There is no Kali command to run for this preparation step.
