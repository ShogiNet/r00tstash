#pragma once

#include <cstddef>
#include <cstdint>

void esp_fill_random(void* buf, size_t len);

namespace r00t_mock {
void seedRandom(uint64_t seed);
}
