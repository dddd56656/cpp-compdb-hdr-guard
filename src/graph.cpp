#include "graph.hpp"

#include <algorithm>
#include <bit>
#include <cstdint>
#include <limits>
#include <unordered_set>

namespace chg {
namespace {

constexpr std::size_t kInvalidIndex = std::numeric_limits<std::size_t>::max();
constexpr std::size_t kMaxBitsetNodes = 16384u;

struct TarjanFrame {
  std::size_t node = 0u;
  std::size_t next_edge = 0u;
};

}  // namespace

GraphMetrics analyze_include_graph(std::vector<std::string> nodes,
                                   std::vector<GraphEdge> edges) {
  GraphMetrics metrics;
  const std::size_t n = nodes.size();
  metrics.nodes = std::move(nodes);
  metrics.edges = std::move(edges);
  metrics.fan_in.assign(n, 0u);
  metrics.fan_out.assign(n, 0u);
  metrics.transitive_counts.assign(n, 0u);
  metrics.max_depth_by_node.assign(n, 0u);

  if (n == 0u) {
    return metrics;
  }

  // Deduplicate adjacency edges for graph structure and fan-in/fan-out metrics.
  std::vector<std::vector<std::size_t>> adj(n);
  std::vector<bool> self_loop(n, false);
  for (const auto& e : metrics.edges) {
    if (e.from >= n || e.to >= n) {
      continue;
    }
    if (e.from == e.to) {
      self_loop[e.from] = true;
    }
    adj[e.from].push_back(e.to);
  }
  for (std::size_t u = 0u; u < n; ++u) {
    auto& list = adj[u];
    std::sort(list.begin(), list.end());
    list.erase(std::unique(list.begin(), list.end()), list.end());
    metrics.fan_out[u] = list.size();
    for (std::size_t v : list) {
      ++metrics.fan_in[v];
    }
  }

  // Strictly iterative Tarjan SCC algorithm (no recursion; immune to CWE-674).
  std::vector<std::size_t> disc(n, kInvalidIndex);
  std::vector<std::size_t> low(n, 0u);
  std::vector<bool> on_stack(n, false);
  std::vector<std::size_t> tarjan_stack;
  tarjan_stack.reserve(n);

  std::vector<std::size_t> comp_id(n, kInvalidIndex);
  std::vector<std::vector<std::size_t>> sccs;  // Output in reverse topological order (sinks first).
  std::size_t timer = 0u;

  std::vector<TarjanFrame> call_stack;
  call_stack.reserve(std::min<std::size_t>(n, 1024u));

  for (std::size_t root = 0u; root < n; ++root) {
    if (disc[root] != kInvalidIndex) {
      continue;
    }
    disc[root] = low[root] = timer++;
    tarjan_stack.push_back(root);
    on_stack[root] = true;
    call_stack.push_back(TarjanFrame{root, 0u});

    while (!call_stack.empty()) {
      TarjanFrame& frame = call_stack.back();
      const std::size_t u = frame.node;
      if (frame.next_edge < adj[u].size()) {
        const std::size_t v = adj[u][frame.next_edge++];
        if (disc[v] == kInvalidIndex) {
          disc[v] = low[v] = timer++;
          tarjan_stack.push_back(v);
          on_stack[v] = true;
          call_stack.push_back(TarjanFrame{v, 0u});
        } else if (on_stack[v]) {
          low[u] = std::min(low[u], disc[v]);
        }
      } else {
        call_stack.pop_back();
        if (!call_stack.empty()) {
          const std::size_t parent = call_stack.back().node;
          low[parent] = std::min(low[parent], low[u]);
        }
        if (low[u] == disc[u]) {
          const std::size_t cid = sccs.size();
          std::vector<std::size_t> comp;
          while (true) {
            const std::size_t w = tarjan_stack.back();
            tarjan_stack.pop_back();
            on_stack[w] = false;
            comp_id[w] = cid;
            comp.push_back(w);
            if (w == u) {
              break;
            }
          }
          std::sort(comp.begin(), comp.end());
          sccs.push_back(std::move(comp));
        }
      }
    }
  }

  for (const auto& comp : sccs) {
    if (comp.size() >= 2u || (comp.size() == 1u && self_loop[comp[0]])) {
      metrics.cycle_sccs.push_back(comp);
    }
  }
  std::sort(metrics.cycle_sccs.begin(), metrics.cycle_sccs.end(),
            [](const auto& a, const auto& b) {
              return a.empty() || b.empty() ? a.size() < b.size() : a[0] < b[0];
            });

  const std::size_t num_sccs = sccs.size();
  std::vector<std::size_t> comp_depth(num_sccs, 0u);

  if (n <= kMaxBitsetNodes) {
    const std::size_t words = (n + 63u) / 64u;
    std::vector<std::vector<std::uint64_t>> reach(num_sccs);

    for (std::size_t cid = 0u; cid < num_sccs; ++cid) {
      auto& bits = reach[cid];
      bits.assign(words, 0u);
      const auto& comp = sccs[cid];
      const bool is_cycle = (comp.size() >= 2u) || (comp.size() == 1u && self_loop[comp[0]]);
      std::size_t best_depth = 0u;

      if (is_cycle) {
        for (std::size_t member : comp) {
          bits[member / 64u] |= (std::uint64_t{1} << (member % 64u));
        }
      }

      for (std::size_t u : comp) {
        for (std::size_t v : adj[u]) {
          const std::size_t cv = comp_id[v];
          if (cv == cid) {
            continue;
          }
          bits[v / 64u] |= (std::uint64_t{1} << (v % 64u));
          const auto& vbits = reach[cv];
          for (std::size_t w = 0u; w < words; ++w) {
            bits[w] |= vbits[w];
          }
          best_depth = std::max(best_depth, 1u + comp_depth[cv]);
        }
      }
      comp_depth[cid] = best_depth;

      std::size_t count = 0u;
      for (std::uint64_t word : bits) {
        count += static_cast<std::size_t>(std::popcount(word));
      }
      for (std::size_t u : comp) {
        const bool self_bit = (bits[u / 64u] & (std::uint64_t{1} << (u % 64u))) != 0u;
        const std::size_t u_count = (self_bit && count > 0u) ? (count - 1u) : count;
        metrics.transitive_counts[u] = u_count;
        metrics.max_depth_by_node[u] = best_depth;
        metrics.max_depth = std::max(metrics.max_depth, best_depth);
        metrics.max_transitive = std::max(metrics.max_transitive, u_count);
      }
    }
  } else {
    // Fallback for huge graphs: compute exact condensation-DAG depth without O(V^2) bitsets.
    for (std::size_t cid = 0u; cid < num_sccs; ++cid) {
      std::size_t best_depth = 0u;
      for (std::size_t u : sccs[cid]) {
        for (std::size_t v : adj[u]) {
          const std::size_t cv = comp_id[v];
          if (cv != cid) {
            best_depth = std::max(best_depth, 1u + comp_depth[cv]);
          }
        }
      }
      comp_depth[cid] = best_depth;
      for (std::size_t u : sccs[cid]) {
        metrics.max_depth_by_node[u] = best_depth;
        metrics.transitive_counts[u] = metrics.fan_out[u];
        metrics.max_depth = std::max(metrics.max_depth, best_depth);
        metrics.max_transitive = std::max(metrics.max_transitive, metrics.fan_out[u]);
      }
    }
  }

  return metrics;
}

}  // namespace chg
