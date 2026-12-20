#pragma once

#include <cstddef>
#include <string>
#include <vector>

#include "types.hpp"

namespace chg {

GraphMetrics analyze_include_graph(std::vector<std::string> nodes,
                                   std::vector<GraphEdge> edges);

}  // namespace chg
