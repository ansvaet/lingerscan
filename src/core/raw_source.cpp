#include "core/raw_source.hpp"

namespace lingerscan {

std::vector<Region> RawSource::regions() {
    Region r;
    r.end = file_.size();
    r.perms = "rw-p";  // contents of writable memory; makes the scanner take it
    r.path = file_.path();
    r.kind = RegionKind::Raw;
    return {r};
}

} // namespace lingerscan
