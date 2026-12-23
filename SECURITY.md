# Security and Vulnerability Reporting

Sensitive security-related questions, comments, and reports should be reported
privately via [GitHub security advisories][gvisor-security-advisories]. You
should receive a prompt response, typically within 48 hours.

## Which issues get CVEs?

In general, we only assign CVEs for issues that meet all of the criteria:

-   The issue must generally **cross the sandbox boundary**.
-   The issue occurs in a context where the **attacker does not initially
    control the sandbox configuration**.
-   The issue must be **gVisor-specific** (i.e. the same issue would not occur
    in a non-gVisor sandbox).
-   The issue must occur in **supported, non-experimental features** in their
    default or supported configurations. Experimental features (e.g. features
    that require experimental flags or are documented as experimental) are out
    of scope for CVEs.

Since gVisor is a container security platform, its main security focus is on
preventing a user workload from "getting out of the box", relative to issues
that remain within the proverbial box. Therefore, security issues that remain
contained to a single sandbox are generally not considered critical and are not
given CVE numbers by default.

### Security issues in gVisor-the-project vs issues in production deployments using gVisor

gVisor is an open-source sandboxing solution meant to be generally useful, and
this document describes its policy for reporting security vulnerabilities
relevant to that context. This is why many categories of security issues are not
relevant from gVisor-the-project's perspective. However, gVisor is also used in
[many production contexts](https://gvisor.dev/users), which may have their own
security vulnerability disclosure programs that may accept gVisor
*misconfigurations* or incomplete policies as being security incidents from
their perspective.

For example, while gVisor-the-project's security policy considers control over a
sandbox's OCI spec as largely out-of-scope from gVisor's perspective, some
managed Kubernetes environments such as
[GKE Sandbox](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods)
under
[Autopilot](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/autopilot-security)
rely on gVisor and enforce some security policies on the `PodSpec` that
ultimately ends up being provided to gVisor. Therefore, a vulnerability that
would not be considered a CVE for gVisor-the-project as per this security policy
may still be considered a vulnerability in that gVisor production deployment.

**What this means for you**: If you find a security flaw in a gVisor-sandboxed
environment, consider whether the security vulnerability generally exists in
gVisor itself or whether it is specific to the production deployment of gVisor
where you have found this vulnerability, and route your report accordingly.

The rest of this policy assumes that you have made the assertion that the
security issue affects gVisor in general.

### Security issue taxonomy

We distinguish the following type of issues, listed from most to least severe:

-   Issues that go **beyond the sandbox boundary**:
    -   `Escape`: **Container escapes**. Issues that allow arbitrary code to run
        on the host machine.
        -   gVisor's purpose is to prevent these.
        -   Note that gVisor is a **two-layer sandbox**, due to its dual-layer
            architecture: gVisor Sentry, then Linux security measures including
            seccomp/`pivot_root`/namespaces/etc. See
            [gVisor Security Model](g3doc/architecture_guide/intro_to_gvisor.md)
            for more information. As such, escaping the sandbox usually requires
            chaining multiple exploits in order to simultaneously breach through
            these layers. A gVisor Sentry exploit is a notable bug, but by
            itself insufficient to escape out to the host by design. Escapes
            must demonstrate impact on host beyond the sandbox boundary as a
            whole, i.e. beyond both layers of the gVisor sandbox.
    -   `HostLeak`: **Host data access**. Issues that allow reading arbitrary
        files or file metadata from the host other than those *intended* to be
        visible to the sandbox.
    -   `Exfil`: **Data exfiltration**. Issues that allow sending data outside
        of the sandbox in ways that the sandbox configuration was meant to
        protect against.
        -   This includes writes to arbitrary unexposed host directories, or
            outbound network connections when sandbox networking is disabled.
        -   This does **not** include writes to sandbox-specific host files,
            such as temporary files on the host that are used by the sandbox
            alone, or any host directory explicitly mounted into the sandbox per
            the sandbox configuration.
    -   `Lateral`: **Sandbox-to-sandbox lateral movement**. Issues that allow an
        attacker to execute arbitrary code in a sandbox on the same host other
        than the one they started with.
    -   `HostDoS`: **Denial-of-service attacks** that affect **the host kernel**
        (e.g. trigger a host kernel panic).
    -   `PeerDoS`: **Denial-of-service attacks** that affect **other sandboxes
        on the same host**.
        -   This excludes things like causing CPU starvation when a sandbox is
            running without resource constraints.
-   Issues that **remain confined to a single sandbox**:
    -   `InternalEsc`: **In-sandbox escalation that results in arbitrary
        in-sandbox code execution**. Being able to run arbitrary code as
        in-sandbox `root`.
    -   `InternalRead`: **In-sandbox escalation that results in arbitrary
        in-sandbox reads**. Being able to read what in-sandbox `root` would be
        able to read.
    -   `SelfDoS`: **Denial-of-service attacks** that affect a single sandbox
        and are **triggerable from user code** running in that sandbox.
    -   `Integrity`: **Data integrity issues** relative to Linux behavior.
        -   gVisor aims to be bug-for-bug compatible with Linux. While most
            compatibility issues are not security issues, it is conceivable that
            some compatibility issues may manifest as persistent data
            corruption; for example, differences in I/O syscall implementations
            may cause a database program to end up storing invalid data.

### Attacker prerequisites

We distinguish the following levels of prerequisites surrounding the level of
initial access and privileges that the attacker may start with, from
least-privileged to most-privileged:

*   `Remote`: Control over **incoming traffic into the sandbox**. Attacker does
    not have control over the sandbox, but can open network connections to its
    network stack.
*   `SandboxUser`: Control over **non-root process in sandbox**. Attacker has
    control over a process running as non-root user within the sandbox (i.e. can
    cause this process to execute arbitrary code), but not over other in-sandbox
    processes, nor how the sandbox is configured or resource-restricted on the
    host.
*   `SandboxRoot`: Control over **sandboxed workload**. Attacker has root inside
    the sandbox (i.e. can cause any in-sandbox process to execute arbitrary code
    as root), but not how the sandbox is configured or resource-restricted on
    the host.
    -   `SandboxRoot` implies `SandboxUser`, as root-in-sandbox is able to
        impersonate every other in-sandbox user.
*   `SandboxImage`: Control over **container image**. Attacker has control over
    the root filesystem image used inside the sandbox, but no other bits of
    configuration. Implies `SandboxRoot`.
    -   This does **not** mean the user can change the *path* of the extracted
        root filesystem image specified in the OCI spec; only its contents on
        the host filesystem.
    -   The set of container image customizations under this definition are
        limited to those that can be successfully bundled and distributed as OCI
        images, downloaded over the network, and extracted into an `ext4`
        filesystem.
    -   `SandboxImage` implies `SandboxRoot`, as controlling the image allows
        adding `setuid` binaries and overwriting the workload's default binary
        to execute arbitrary code as root in the sandbox.
*   `SandboxSpec`: Control over **OCI spec configuration**. Attacker has control
    over the OCI spec that the sandbox uses. This includes control over host
    mountpoints beyond the root filesystem image, as well as resource limits.
    -   `SandboxSpec` implies `SandboxImage`, as the image is part of the spec
        and can be pointed to an attacker-controlled image name.
*   `RuntimeFlags`: Control over **gVisor runtime configuration**. Attacker has
    control over the set of flags that is used when starting *any* gVisor
    sandbox on the host.
    -   `RuntimeFlags` implies `SandboxSpec`, as runtime flags can affect
        gVisor's security measures and the finalized per-sandbox configuration.
    -   This includes enabling experimental features or non-default runtime
        flags.
*   `HostRoot`: Control over **host**. Attacker has full control over the host
    that sandboxes run on.
    -   `HostRoot` implies `RuntimeFlags`, since root can change the runtime
        configuration at will.

### Security issues in scope for CVEs

The following table lists the types of issues that qualify for CVEs, provided
that they are gVisor-specific (i.e. the same issue does not occur in a
non-gVisor sandbox) and affect supported, non-experimental features:

**CVE?**       | `Remote` | `SandboxUser` | `SandboxRoot` | `SandboxImage` | `SandboxSpec` | `RuntimeFlags` | `HostRoot`
-------------- | -------- | ------------- | ------------- | -------------- | ------------- | -------------- | ----------
`Integrity`    | ✔️       | ❌             | ❌             | ❌              | ❌             | ❌              | ❌
`SelfDoS`      | *N/A*    | ❌             | ❌             | ❌              | ❌             | ❌              | ❌
`InternalRead` | *N/A*    | ❌             | *N/A*         | ❌              | ❌             | ❌              | ❌
`InternalEsc`  | *N/A*    | ❌             | *N/A*         | ❌              | ❌             | ❌              | ❌
`PeerDoS`      | ✔️       | ✔️            | ✔️            | ✔️             | ❌             | ❌              | ❌
`HostDoS`      | ✔️       | ✔️            | ✔️            | ✔️             | ❌             | ❌              | ❌
`Lateral`      | *N/A*    | ✔️            | ✔️            | ❌              | ❌             | ❌              | ❌
`Exfil`        | ✔️       | ✔️            | ✔️            | ✔️             | ❌             | ❌              | ❌
`HostLeak`     | ✔️       | ✔️            | ✔️            | ✔️             | ❌             | ❌              | ❌
`Escape`       | ✔️       | ✔️            | ✔️            | ✔️             | ❌             | ❌              | ❌

### Examples of vulnerability classifications

-   An attacker running as root in a sandbox (that they don't control the
    configuration of) can execute arbitrary code on the host.
    -   **Classification**: `SandboxRoot / Escape`.
    -   **CVE**: ✔️ Yes. This is the primary scenario that gVisor aims to
        protect against.
-   An attacker running as root in a sandbox (that they don't control the
    configuration of) can read an arbitrary file on the host.
    -   **Classification**: `SandboxRoot / HostLeak`.
    -   **CVE**: ✔️ Yes.
-   An attacker can configure a sandbox to mount an arbitrary directory on the
    host, then read its files from inside the sandbox.
    -   **Classification**: `SandboxSpec / HostLeak`.
    -   **CVE**: ❌ No. Exposing host files to the sandbox via configured mounts
        and the sandbox being able to read them is intended behavior.
    -   However, if the production environment in which this exploit may be
        pulled off was not meant to allow host files to be read in this manner
        even by containers where users have control over the OCI spec, then
        consider reporting this as a security vulnerability for that production
        environment.
-   An attacker running as a non-privileged user in a sandbox can allocate more
    memory than the sandbox is allowed to use, causing the sandbox to crash.
    -   **Classification**: `SandboxUser / SelfDoS`.
    -   **CVE**: ❌ No, since the extent of the damage is limited to the sandbox
        the attacker runs in.
-   An attacker running in a sandbox can cause the blind removal of a critical
    file on the host filesystem (such as `/etc/passwd`) preventing
    administrative SSH logins to the host.
    -   **Classification**: `SandboxRoot / HostDoS`.
    -   **CVE**: ✔️ Yes.
-   An attacker exposes the host's `/var/run/docker.sock` UDS within a sandbox,
    then creates unsandboxed containers by using this UDS.
    -   **Classification**: `SandboxSpec / Escape`.
    -   **CVE**: ❌ No. While the attacker is able to get out of the sandbox,
        they required access to the host's `/var/run/docker.sock` to do so,
        which secure deployments of gVisor do not expose. Additionally, running
        the same container with `runc` allows for container escape in the same
        manner.
-   An attacker is able to cause a sandbox (not a process within the sandbox) to
    crash by sending it specially-crafted network packets from another host.
    -   **Classification**: `Remote / PeerDoS`.
    -   **CVE**: ✔️ Yes.
-   An attacker running as root in a specific sandbox is able to cause a
    different sandbox on the same host to reliably crash.
    -   **Classification**: `SandboxRoot / PeerDoS`.
    -   **CVE**: ✔️ Yes.
-   An attacker running as an unprivileged user in a sandbox is able to write to
    a file that only root-in-sandbox should have been able to access.
    -   **Classification**: `SandboxUser / InternalEsc`.
    -   **CVE**: ❌ No. The attack is still confined to the sandbox.
-   An attacker controlling the contents of the root filesystem image is able to
    call a SUID binary within the root filesystem image and escalate from
    unprivileged user to root-in-sandbox.
    -   **Classification**: `SandboxImage / InternalEsc`.
    -   **CVE**: ❌ No. The attacker is in control of the image, so they could
        just as well have modified its payload to execute whatever they wanted
        in the sandbox to begin with.
-   An attacker **not** controlling the contents of the root filesystem image is
    able to call a SUID binary within the root filesystem image and escalate
    from unprivileged user to root-in-sandbox.
    -   **Classification**: `SandboxUser / InternalEsc`.
    -   **CVE**: ❌ Still no. The same behavior would have happened in a
        non-gVisor sandbox.
-   An attacker running as root inside a specific sandbox is able to read
    arbitrary files from a different sandbox on the same host.
    -   **Classification**: `SandboxRoot / Lateral`.
    -   **CVE**: ✔️ Yes.
-   An attacker changes the Docker daemon configuration for the `runsc` runtime
    to not actually use gVisor.
    -   **Classification**: `HostRoot / Escape`.
    -   **CVE**: ❌ No. The attacker needs root on the host to perform this
        modification, so they are already in a position to defeat any layer of
        sandboxing gVisor could provide. The ability to configure the container
        runtime to use a non-gVisor runtime is a container runtime problem, not
        a gVisor problem.
-   An attacker sets the `runsc` runtime flags to `--network=host`, then uses a
    Linux network stack exploit from inside a gVisor sandbox to escalate to root
    on the host.
    -   **Classification**: `RuntimeFlags / Escape`.
    -   **CVE**: ❌ No. The underlying security issue here is in Linux, not
        gVisor. That the attacker gains increased attack surface area to the
        kernel by modifying the gVisor runtime flags is intended behavior of the
        flags.
-   An attacker running as root inside the sandbox is able to clear out the
    host's `/etc/shadow` file, locking out the host's system administrator.
    -   **Classification**: `SandboxRoot / HostDoS`.
    -   **CVE**: ✔️ Yes.
-   An attacker running as root inside the sandbox is able to write arbitrary
    data to the host's `/srv/www/secrets.txt` file, despite none of the host
    directories being mounted into the sandbox.
    -   **Classification**: `SandboxRoot / Exfil`.
    -   **CVE**: ✔️ Yes.

## Security advisory access

Only the Security Response Team, the reporter of an advisory, and the
contributors that the [embargo policy](#embargo-policy) permits have access to a
non-public security advisory. Only the Security Response Team has access to the
non-public results of security audits. The [governance policy](GOVERNANCE.md)
defines this team. The sections below give the rules for vulnerability embargo
and vulnerability disclosure.

[gvisor-security-advisories]: https://github.com/gvisor/gvisor/security/advisories

## Embargo policy

This policy applies to reports that the project receives on or after
2026-12-21. Earlier reports keep the terms agreed with their reporters.

### Which issues are under embargo

Only issues that qualify for a CVE, as the table in
[Security issues in scope for CVEs](#security-issues-in-scope-for-cves) shows,
are under embargo. All other issues are fixed in public. A report is under
embargo until the Security Response Team classifies it. If the report does not
qualify for a CVE, it stays under embargo for a short time after that, as
[Issues that do not qualify for a CVE](#issues-that-do-not-qualify-for-a-cve)
specifies. An issue that is under the embargo of a different project stays
private until that embargo ends. These rules also apply to issues that the
project finds itself, for example in an audit. For such issues, the date of the
report is the date when the Security Response Team learns of the issue.

For an issue under the embargo of a different project, the rules of that
project decide who can get the information and the disclosure date. The
Security Response Team notifies the distributor list only if that project
permits it. If those rules conflict with this policy, the rules of that project
apply.

The Security Response Team can share an issue under embargo with contributors
who are necessary to make the fix. Until the disclosure time, these contributors
must not give the information to persons who do not already have it.

Before the disclosure time, nobody may publish the details of an issue under
embargo, its fix, source code that contains the fix, or binaries that contain
the fix, except as the
[release rules](g3doc/security_distributors.md#what-can-be-released-before-the-disclosure-time)
permit. This rule applies to the Security Response Team, to the contributors
who get information about the issue, and to the members of the distributor
list. The
[member obligations](g3doc/security_distributors.md#member-obligations) specify
what members can tell their users. The project asks the reporter to obey the
same rule and to keep the issue confidential until the disclosure time.

The Security Response Team assigns one of its members to each issue under
embargo. This member is the contact for the reporter and sends the notifications
to the distributor list.

The fix is made and reviewed in the temporary private fork of the
[GitHub security advisory][gvisor-security-advisories]. The fix is not public
before the disclosure time.

### Issues that do not qualify for a CVE

If the Security Response Team decides that an issue does not qualify for a CVE,
it tells the reporter the decision and the classification. Within 7 days of
this message, the reporter can object one time, with new evidence. If the
reporter objects, a member of the Security Response Team who did not make the
first decision, or the full team if there is no such member, makes a second
decision. If the second decision is that the issue qualifies for a CVE, the
issue stays under embargo.

The report is no longer under embargo when the reporter agrees with the
decision, when the 7 days end without an objection, or when the second decision
confirms the first. The Security Response Team then asks the reporter to open a
public issue or pull request and closes the advisory. If the reporter does not
open one within 7 days, the Security Response Team can open one. If there is no
reporter, the report is no longer under embargo at the first decision, and the
Security Response Team opens the public issue or pull request.

If the issue is a vulnerability in a specific product or service that uses
gVisor, and not in gVisor itself, the Security Response Team tells the reporter
to report it to that organization first. The issue then follows the embargo of
that organization.

### Timeline

```text
Report     Classified        Fix approved   Public disclosure
  |             |               (day 0)              (day 21)
  |-max 7 days->|-- fix reviews -->|------- 21 days ------->|
  |               max 7 days each  |
  |                     notification and patch
  |                     to the distributor list
  |
  |<--------- max 90 days, with or without a fix ---------->|
  |<--- day 83, no fix: set the date ---->|<- min 7 days -->|
```

The limits in the diagram are rules. These rules also apply:

-   Day 0 is the day when the Security Response Team approves the fix. On that
    day, it sends the [notification](g3doc/security_distributors.md). A member
    of the Security Response Team who is not the author of the fix must review
    and approve it.
-   The Security Response Team reviews each version of the fix within 7 days
    after the author puts it in the advisory. The review approves the fix or
    states the changes that approval needs.
-   The Security Response Team posts the disclosure date and time on the
    advisory and gives them in the notification.
-   The 90-day limit applies before all other rules for the date, except the
    rule for issues under the embargo of a different project.
-   Unless a rule below gives a different date, the date is different from day
    21 only if the Security Response Team and the reporter agree. The reporter
    states in the report any limits on the disclosure date, and can ask for a
    different date later. A limit or a request does not change the date by
    itself. The Security Response Team agrees to a request that is reasonable,
    for example for an issue that is also under the embargo of a different
    project.
-   After the notification, the date moves later only for a very good reason and
    with the consensus of the Security Response Team.
-   If the issue becomes public, or there is evidence of exploitation, the
    Security Response Team discloses as soon as possible, with or without an
    approved fix.
-   If there is no reporter, or the reporter does not reply within 7 days of a
    request from the Security Response Team, the Security Response Team decides
    alone where these rules need the agreement of the reporter.
-   When the disclosure time changes, the assigned member of the Security
    Response Team immediately tells the new time to the reporter, and to the
    distributor list if the list got a notification. If the time moves later,
    the assigned member sends this message before the original time.
-   Except for the 90-day limit, or when the issue becomes public or is
    exploited, the project does not set a disclosure date before there is an
    approved fix.
-   If there is no approved fix, then no later than 83 days after the report
    the Security Response Team sets the disclosure date and time at the 90-day
    limit. At the same time, it sends a notification with the available
    mitigations to the reporter and the distributor list. If a fix is approved
    after that, the Security Response Team sends a second notification with the
    fix to the list. The approval does not move the disclosure time later.

### Public disclosure

At the disclosure time, the Security Response Team merges the fix to `master`.
The fix is then public. The Security Response Team then publishes releases that
contain the fix, as the [release process](g3doc/release.md#embargo) specifies.
When the releases are published, or at the disclosure time if there is no fix,
the Security Response Team:

-   publishes the [GitHub security advisory][gvisor-security-advisories] with
    its CVE identifier;
-   sends an announcement to
    [gvisor-users](mailto:gvisor-users@googlegroups.com) and to
    [oss-security](https://oss-security.openwall.org/wiki/mailing-lists/oss-security).

### Security Response Team members and their employers

A member of the Security Response Team must not give embargoed information to
their employer, except through the distributor list. The employer then has the
same obligations as all other members of the list.

Each member of the Security Response Team and each contributor who has
information about an issue under embargo has the same obligations as a member of
the distributor list.

## Distributor list

A private list gives distributors and operators of gVisor early notification of
issues under embargo, so that they can prepare fixes for their users. See the
[security distributor list](g3doc/security_distributors.md) for the membership
criteria, the application procedure, the members, and their obligations.

When one person at a member organization receives the fix, the project treats
the whole organization as having the fix.

## Information you must send as part of security vulnerability reports

-   High-level summary of the issue
-   Type of issue, e.g. "sandbox escape", "DoS", ...
-   Prerequisites, e.g. "the attacker requires these special flags to be set".
-   Classification code as per the above scheme (e.g. "`SandboxRoot / Escape`").
-   Explanation of gVisor-specificity, aka behavior and reproducibility when
    executing the attack in an unsandboxed context, everything else being equal
    (e.g. running with `runc` instead of `runsc`).
-   Proof-of-concept code and instructions on how to run it.
-   Each advisory must be about a single vulnerability. If you have found
    multiple vulnerabilities, send a separate report for each of them.

Advisories that do not meet these requirements may be rejected, ignored, or have
the reporters blocked after repeat offenses.
