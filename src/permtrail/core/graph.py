"""The privilege graph and its deterministic, cycle-safe path finder.

Design decision (recorded because it is expensive to reverse): the graph and its
traversal are implemented **in-house on the standard library**. Two reasons.

1. *Dependency minimalism.* A security tool that people run over their
   infrastructure config should have a tiny dependency surface.
2. *Determinism.* No third-party graph library guarantees stable iteration order
   across versions. Permtrail sorts nodes and outgoing edges by an explicit
   composite key **before every expansion**, so path output is byte-stable and
   CI diffs mean something.

Path finding is best-first over *simple* paths (a node never repeats within one
path), which makes cycles harmless without a separate cycle detector, and returns
results shortest-first. It is guided by the exact distance from every node to the
terminal, so the shortest path is always found; ``max_depth``, the number of
alternates and an expansion budget bound only how many *further* routes are listed.
"""

from __future__ import annotations

import heapq
from collections import deque
from collections.abc import Callable, Iterable, Sequence

from permtrail.core.models import FUTURE_SECRETS, Edge, NodeRef, NodeType, Path

#: Default maximum number of hops explored from any source.
DEFAULT_MAX_DEPTH = 6

#: Shortest path per (source, terminal) plus this many alternates.
DEFAULT_ALTERNATES = 2

#: Ceiling on expansions while looking for *alternates* to one terminal. The
#: shortest path is never subject to it; when hit, the search reports truncation.
DEFAULT_EXPANSION_BUDGET = 50_000

TerminalPredicate = Callable[[NodeRef], bool]


class PrivilegeGraph:
    """A directed multigraph of subjects, roles, workloads and terminals."""

    def __init__(self) -> None:
        self._nodes: dict[str, NodeRef] = {}
        self._out: dict[str, dict[str, Edge]] = {}
        self._in: dict[str, dict[str, Edge]] = {}
        self._sorted_out_cache: dict[str, tuple[Edge, ...]] = {}
        #: (terminal, terminal set) -> node id -> hops to it. Cleared on insert.
        self._distance_cache: dict[tuple[str, frozenset[str]], dict[str, int]] = {}
        self._terminal_cache: dict[TerminalPredicate, tuple[NodeRef, ...]] = {}
        self.truncated = False

    # -- construction ------------------------------------------------------

    def add_node(self, node: NodeRef) -> NodeRef:
        """Insert a node (idempotent) and return it."""
        if node.id in self._nodes:
            return node
        self._nodes[node.id] = node
        self._terminal_cache.clear()
        self._out.setdefault(node.id, {})
        self._in.setdefault(node.id, {})
        return node

    def add_edge(self, edge: Edge) -> bool:
        """Insert an edge, de-duplicating on :attr:`Edge.key`.

        Returns True if the edge was stored. Duplicate keys keep the most certain
        edge, and the *first* of equally certain ones, so repeated derivation is
        stable: two grants of the same power are one edge, at its best evidence.
        """
        self.add_node(edge.source)
        self.add_node(edge.target)
        bucket = self._out[edge.source.id]
        existing = bucket.get(edge.key)
        if existing is not None and existing.confidence.rank <= edge.confidence.rank:
            return False
        bucket[edge.key] = edge
        self._in[edge.target.id][edge.key] = edge
        self._sorted_out_cache.pop(edge.source.id, None)
        self._distance_cache.clear()
        return True

    # -- inspection --------------------------------------------------------

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        return sum(len(b) for b in self._out.values())

    def nodes(self) -> list[NodeRef]:
        """All nodes, in deterministic order."""
        return sorted(self._nodes.values(), key=lambda n: n.sort_key)

    def edges(self) -> list[Edge]:
        """All edges, in deterministic order."""
        return sorted(
            (e for bucket in self._out.values() for e in bucket.values()),
            key=lambda e: (e.source.sort_key, e.sort_key),
        )

    def outgoing(self, node: NodeRef | str, traversable_only: bool = False) -> tuple[Edge, ...]:
        """Outgoing edges, **sorted before expansion**. This is the determinism
        guarantee: traversal never sees insertion order."""
        node_id = node if isinstance(node, str) else node.id
        cached = self._sorted_out_cache.get(node_id)
        if cached is None:
            bucket = self._out.get(node_id, {})
            cached = tuple(sorted(bucket.values(), key=lambda e: e.sort_key))
            self._sorted_out_cache[node_id] = cached
        if traversable_only:
            return tuple(e for e in cached if e.traversable)
        return cached

    # -- path finding ------------------------------------------------------

    def find_paths(
        self,
        source: NodeRef,
        is_terminal: TerminalPredicate,
        max_depth: int = DEFAULT_MAX_DEPTH,
        alternates: int = DEFAULT_ALTERNATES,
        expansion_budget: int = DEFAULT_EXPANSION_BUDGET,
    ) -> list[Path]:
        """Shortest path per reachable terminal, plus up to ``alternates`` more.

        A reverse breadth-first pass from each terminal first labels every node
        with its exact distance to it. The forward search then expands only
        prefixes that can still finish within ``max_depth``, cheapest first, so
        the shortest path is found without wandering and the budget can only
        ever cost an *alternate*, never the answer.
        """
        if max_depth <= 0 or source.id not in self._nodes:
            return []
        terminals = self._terminals(is_terminal)
        paths: list[Path] = []
        for terminal in terminals:
            if terminal.id == source.id:
                continue
            distance = self._distances_to(terminal, terminals)
            paths.extend(
                self._paths_to_one(
                    source, terminal, distance, max_depth, 1 + max(0, alternates), expansion_budget
                )
            )
        paths.sort(key=lambda p: p.sort_key)
        return paths

    def _terminals(self, is_terminal: TerminalPredicate) -> tuple[NodeRef, ...]:
        cached = self._terminal_cache.get(is_terminal)
        if cached is None:
            cached = tuple(n for n in self.nodes() if is_terminal(n))
            self._terminal_cache[is_terminal] = cached
        return cached

    def _distances_to(self, terminal: NodeRef, terminals: tuple[NodeRef, ...]) -> dict[str, int]:
        """Hops from every node to ``terminal``, never passing through another
        terminal: a chain ends at the first one it reaches."""
        key = (terminal.id, frozenset(t.id for t in terminals))
        cached = self._distance_cache.get(key)
        if cached is not None:
            return cached
        blocked = key[1] - {terminal.id}
        distance = {terminal.id: 0}
        queue: deque[str] = deque([terminal.id])
        while queue:
            node_id = queue.popleft()
            for edge in self._in.get(node_id, {}).values():
                previous = edge.source.id
                if not edge.traversable or previous in distance or previous in blocked:
                    continue
                distance[previous] = distance[node_id] + 1
                queue.append(previous)
        self._distance_cache[key] = distance
        return distance

    def _paths_to_one(
        self,
        source: NodeRef,
        terminal: NodeRef,
        distance: dict[str, int],
        max_depth: int,
        wanted: int,
        expansion_budget: int,
    ) -> list[Path]:
        if distance.get(source.id, max_depth + 1) > max_depth:
            return []
        found: list[Path] = []
        # Ordered by (length of the best completion, weakest confidence so far,
        # edge ranks). So among equally short chains the most certain is found
        # first, and remaining ties fall to the sorted edge order, which is
        # identical on every run.
        heap: list[tuple[int, int, tuple[int, ...], str, tuple[Edge, ...]]] = [
            (distance[source.id], 0, (), source.id, ())
        ]
        # Only the best ``wanted`` prefixes ending at a node can matter, which is
        # what keeps a densely connected graph polynomial.
        visits: dict[str, int] = {}
        expansions = 0
        while heap and len(found) < wanted:
            _, weakest, ranks, node_id, walked = heapq.heappop(heap)
            if node_id == terminal.id:
                found.append(Path(walked))
                continue
            visits[node_id] = visits.get(node_id, 0) + 1
            if visits[node_id] > wanted:
                continue
            visited = {source.id, *(e.target.id for e in walked)}
            depth = len(walked) + 1
            for rank, edge in enumerate(self.outgoing(node_id, traversable_only=True)):
                target_id = edge.target.id
                remaining = distance.get(target_id)
                if remaining is None or depth + remaining > max_depth or target_id in visited:
                    continue
                expansions += 1
                if expansions > expansion_budget and found:
                    self.truncated = True
                    return found
                heapq.heappush(
                    heap,
                    (
                        depth + remaining,
                        max(weakest, edge.confidence.rank),
                        (*ranks, rank),
                        target_id,
                        (*walked, edge),
                    ),
                )
        return found

    def paths_to_terminals(
        self,
        sources: Iterable[NodeRef],
        is_terminal: TerminalPredicate,
        max_depth: int = DEFAULT_MAX_DEPTH,
        alternates: int = DEFAULT_ALTERNATES,
        expansion_budget: int = DEFAULT_EXPANSION_BUDGET,
    ) -> list[Path]:
        """The bulk query the engine uses: every source to every terminal."""
        results: list[Path] = []
        for source in sorted(set(sources), key=lambda n: n.sort_key):
            results.extend(
                self.find_paths(
                    source,
                    is_terminal,
                    max_depth=max_depth,
                    alternates=alternates,
                    expansion_budget=expansion_budget,
                )
            )
        results.sort(key=lambda p: p.sort_key)
        return results

    def sources_reaching(
        self, target: NodeRef, max_depth: int = DEFAULT_MAX_DEPTH
    ) -> dict[str, int]:
        """Node id -> hops, for every node that can reach ``target``."""
        distance = self._distances_to(target, ())
        return {node_id: hops for node_id, hops in distance.items() if 0 < hops <= max_depth}

# --------------------------------------------------------------------------
# Terminal predicates
# --------------------------------------------------------------------------


def is_critical_terminal(node: NodeRef) -> bool:
    """Total compromise: cluster-admin, the node, cluster-wide secret access, or the
    administrator of the cloud account.

    A *namespaced* secret node is deliberately not a terminal. It is a real step
    - reading a namespace's secrets can yield another identity's token - but
    stopping there would truncate the chain before it reaches the thing a reader
    actually cares about, and would let a narrowly-scoped ``resourceNames`` rule
    masquerade as total compromise.
    """
    if node.node_type in (NodeType.CLUSTER_ADMIN, NodeType.NODE, NodeType.CLOUD_ADMIN):
        return True
    return (
        node.node_type is NodeType.SECRET
        and node.namespace is None
        and node.name != FUTURE_SECRETS
    )


def is_high_value_terminal(node: NodeRef) -> bool:
    """The default terminal set used by ``permtrail scan``.

    The critical terminals, plus the Secrets a validating webhook would receive from
    now on. That path is worth showing, but it is rated HIGH, not critical.
    """
    return is_critical_terminal(node) or (
        node.node_type is NodeType.SECRET and node.name == FUTURE_SECRETS
    )


def is_any_secret_terminal(node: NodeRef) -> bool:
    """Any secret access, namespaced or not. Used by ``permtrail paths --to secrets``."""
    return node.node_type is NodeType.SECRET


def is_cloud_identity(node: NodeRef) -> bool:
    """A cloud IAM role or service account, or everything in the account."""
    return node.node_type in (NodeType.CLOUD_IDENTITY, NodeType.CLOUD_ADMIN)


def terminal_predicate_for(selector: str) -> TerminalPredicate:
    """Map a ``--to`` CLI selector onto a predicate."""
    selector = selector.strip().lower()
    if selector in ("cluster-admin", "admin", "clusteradmin"):
        return lambda n: n.node_type is NodeType.CLUSTER_ADMIN
    if selector in ("node", "nodes"):
        return lambda n: n.node_type is NodeType.NODE
    if selector in ("secret", "secrets"):
        return is_any_secret_terminal
    if selector in ("cloud", "cloud-identity"):
        return is_cloud_identity
    if selector == "cloud-admin":
        return lambda n: n.node_type is NodeType.CLOUD_ADMIN
    if selector in ("any", "all"):
        return lambda n: (
            is_critical_terminal(n) or is_any_secret_terminal(n) or is_cloud_identity(n)
        )
    raise ValueError(
        f"unknown terminal selector {selector!r}; expected one of: "
        "cluster-admin, node, secrets, cloud, cloud-admin, any"
    )


def admin_equivalent_subjects(graph: PrivilegeGraph) -> set[str]:
    """Node ids of subjects that already hold cluster-admin.

    Identified by the edge rule H2 emits when a subject is bound to a role
    granting every verb on every resource. Such a subject cannot escalate,
    because there is nowhere above it - and the risk model demotes escalation
    findings on it so they stop burying the binding that granted it.
    """
    return {
        edge.source.id
        for edge in graph.edges()
        if edge.rule_id == "H2" and edge.target.node_type is NodeType.CLUSTER_ADMIN
    }


def describe_terminals(paths: Sequence[Path]) -> dict[str, int]:
    """Count paths per terminal label, for report summaries."""
    counts: dict[str, int] = {}
    for p in paths:
        counts[p.terminal.label()] = counts.get(p.terminal.label(), 0) + 1
    return dict(sorted(counts.items()))
