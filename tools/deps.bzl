"""Rules for dependency checking."""

# DepsInfo provides a list of dependencies found when building a target.
DepsInfo = provider(
    "lists dependencies encountered while building",
    fields = {
        "direct": "the dependencies of the target receiving this provider",
        "nodes": "a dict from targets to a list of their dependencies",
    },
)

def _deps_check_impl(target, ctx):
    if ctx.rule.kind == "go_cross_binary":
        original = ctx.rule.attr.target[DepsInfo]
        nodes = dict(original.nodes)
        if original.direct:
            nodes[target] = original.direct
        return [DepsInfo(direct = original.direct, nodes = nodes)]

    # Check the target's dependencies and add any of our own deps.
    deps = []
    if hasattr(ctx.rule.attr, "deps"):
        for dep in ctx.rule.attr.deps:
            deps.append(dep)

    nodes = {}

    # Keep and propagate each dep's providers.
    if hasattr(ctx.rule.attr, "deps"):
        for dep in ctx.rule.attr.deps:
            if DepsInfo in dep:
                nodes.update(dep[DepsInfo].nodes)

    # Follow wrapper rules that delegate to an underlying binary via
    # `actual_binary`. Attributes with outgoing Starlark transitions are
    # exposed as a list of Targets even for `attr.label`.
    if hasattr(ctx.rule.attr, "actual_binary"):
        actual_binary = ctx.rule.attr.actual_binary
        actual_binaries = actual_binary if type(actual_binary) == "list" else [actual_binary]
        for dep in actual_binaries:
            if type(dep) == "Target" and DepsInfo in dep:
                original = dep[DepsInfo]
                nodes.update(original.nodes)
                deps.extend(original.direct)

    if len(deps) != 0:
        nodes[target] = deps

    return [DepsInfo(direct = deps, nodes = nodes)]

_deps_check = aspect(
    implementation = _deps_check_impl,
    attr_aspects = ["deps", "target", "actual_binary"],
)

def _workspace_of(label):
    # Under bzlmod, external labels have canonical workspace names like
    # "gazelle++go_deps+org_golang_x_sys".
    # Strip prefixes so that "@org_golang_x_sys//..." prefixes match.
    return label.workspace_name.rsplit("+", 1)[-1]

def _parse_prefix(prefix):
    workspace, pkg = prefix.split("//", 1)
    if len(workspace) > 0 and workspace[0] == "@":
        workspace = workspace[1:]
    return workspace, pkg

def _matches_prefix(label, prefix):
    workspace, pkg = _parse_prefix(prefix)
    return _workspace_of(label) == workspace and label.package.startswith(pkg)

def _canonical_go_proto_name(name):
    if name.startswith("_") and name.endswith("_go_proto"):
        return name[1:]
    if name.endswith("_go_stubby"):
        return name[:-len("_go_stubby")] + "_go_proto"
    return name

def _is_allowed(target, ctx):
    canonical_name = _canonical_go_proto_name(target.name)

    # Check the allowlist. It takes precedence over denied prefixes.
    for allowed in ctx.attr.allowed:
        if target == allowed.label:
            return True
        if canonical_name != target.name and _workspace_of(target) == _workspace_of(allowed.label) and target.package == allowed.label.package and canonical_name == allowed.label.name:
            return True

    # Check for denied prefixes.
    for prefix in ctx.attr.denied_prefixes:
        if _matches_prefix(target, prefix):
            return False

    # Check for allowed prefixes.
    for prefix in ctx.attr.allowed_prefixes:
        if _matches_prefix(target, prefix):
            return True

    return False

def _check_definitely_not_allowed(ctx):
    # `deps_test` already rejects any dependency that is not explicitly
    # allowed, but this rejects additions to the allowlist itself, to make
    # it obvious at review time that something that should definitely not
    # be added is still being added. Defense in depth?
    for denied in ctx.attr.definitely_not_allowed_prefixes:
        denied_workspace, denied_pkg = _parse_prefix(denied)
        for allowed in ctx.attr.allowed:
            if _matches_prefix(allowed.label, denied):
                fail("allowed entry %s matches definitely_not_allowed_prefixes entry %s" % (allowed.label, denied))
        for prefix in ctx.attr.allowed_prefixes:
            workspace, pkg = _parse_prefix(prefix)
            if workspace == denied_workspace and (pkg.startswith(denied_pkg) or denied_pkg.startswith(pkg)):
                fail("allowed_prefixes entry %s matches definitely_not_allowed_prefixes entry %s" % (prefix, denied))

def _deps_test_impl(ctx):
    _check_definitely_not_allowed(ctx)

    nodes = {}
    for target in ctx.attr.targets:
        for (node_target, node_deps) in target[DepsInfo].nodes.items():
            # Ignore any disallowed targets. This generates more useful error
            # messages. Consider the case where A dependes on B and B depends
            # on C, and both B and C are disallowed. Avoid emitting an error
            # that B depends on C, when the real issue is that A depends on B.
            if not _is_allowed(node_target.label, ctx) and node_target.label != target.label:
                continue
            bad_deps = []
            for dep in node_deps:
                if not _is_allowed(dep.label, ctx):
                    bad_deps.append(dep)
            if len(bad_deps) > 0:
                nodes[node_target] = bad_deps

    if not nodes:
        return [AnalysisTestResultInfo(success = True, message = "")]

    lines = [
        "Invalid dependencies found. If you're sure you want to add dependencies,",
        "modify this target.",
        "",
    ]
    for target, deps in nodes.items():
        lines.append("%s depends on:" % target.label)
        lines.extend(["\t%s" % dep.label for dep in deps])
    return [AnalysisTestResultInfo(success = False, message = "\n".join(lines))]

def deps_test_rule(targets_cfg = None):
    """Creates an analysis test that checks a dependency allowlist.

    Allow specific targets or use prefixes for packages and directory trees.

    This recursively checks the "deps" attribute of each target, dependencies
    expressed other ways are not checked. For example, protobuf targets pull in
    protobuf code, but aren't analyzed by deps_test.

    Args:
        targets_cfg: Optional configuration transition on the checked targets.

    Returns:
        The dependency analysis test rule.
    """
    return rule(
        implementation = _deps_test_impl,
        attrs = {
            "targets": attr.label_list(
                doc = "The targets to check the transitive dependencies of.",
                aspects = [_deps_check],
                cfg = targets_cfg,
            ),
            "allowed": attr.label_list(
                doc = "The allowed dependency targets.",
            ),
            "allowed_prefixes": attr.string_list(
                doc = "Any packages beginning with these prefixes are allowed.",
            ),
            "denied_prefixes": attr.string_list(
                doc = "Packages beginning with these prefixes are not allowed, " +
                      "even if covered by allowed_prefixes. Targets listed in " +
                      "allowed are still allowed.",
            ),
            "definitely_not_allowed_prefixes": attr.string_list(
                doc = "Packages beginning with these prefixes must not be " +
                      "covered by allowed or allowed_prefixes. Makes " +
                      "'never add these' possible to be defined explicitly in " +
                      "the BUILD file.",
            ),
        },
        analysis_test = True,
    )

deps_test = deps_test_rule()
