// HSMA :: cfold_golden.hpp - P1-12 golden (DEC-230). CANONICAL limbs.
#pragma once
#include <array>
#include <cstdint>
namespace hsma::golden {
inline constexpr std::array<std::uint64_t, 4> CF_RHO_U { {0x3a9ee36bdd8d34f0ull, 0x1e9482fb1f562821ull, 0x93172f34122c6bf7ull, 0x33df406825833c98ull} };

inline constexpr std::array<std::uint64_t, 4> CF_RHO_1 { {0x1833ba3bdfef7da2ull, 0x30bb60a7d502463cull, 0x5a80142e3088ea31ull, 0x170fe24355535a23ull} };

inline constexpr std::array<std::uint64_t, 4> CF_RHO_T { {0x4cb169435c65f1a9ull, 0x224c56fd2c2509cfull, 0xd39cf242ae88eb86ull, 0x3eb99fd6b37cc6e8ull} };

inline constexpr std::array<std::uint64_t, 4> CF_CW_U_X { {0xe65def376cdcd787ull, 0x4b76c57ae53ef29cull, 0xf3199ab92df47895ull, 0x3817f1abe2cd2a96ull} };

inline constexpr std::array<std::uint64_t, 4> CF_CW_U_Y { {0x6a0cf8961f83dc1dull, 0xd9f67fdf9797b082ull, 0xd1775634605500e7ull, 0x257661f919782d1dull} };

inline constexpr std::array<std::uint64_t, 4> CF_CW_1_X { {0xfe48f214e4f62530ull, 0x56a4d9931b5f85ceull, 0x5e6ce270819f213aull, 0x0811cf6e2fb74158ull} };

inline constexpr std::array<std::uint64_t, 4> CF_CW_1_Y { {0xbc735110e1b5614cull, 0x9e51fa216713d4e2ull, 0x680b524cf064467aull, 0x2970a5f1acaa6e9aull} };

inline constexpr std::array<std::uint64_t, 4> CF_CT_1_X { {0xfcdcd6603099ee01ull, 0xc27082034c0301abull, 0xe9146698e0fca8f5ull, 0x17a13575228e098cull} };

inline constexpr std::array<std::uint64_t, 4> CF_CT_1_Y { {0x43d464e3adfa3c40ull, 0x042f9850a6a326edull, 0x86e30f203bf0f76full, 0x3fa874ccf73d4a57ull} };

inline constexpr std::array<std::uint64_t, 4> CF_R1 { {0xb88ee3ca2fad64e6ull, 0x5f18267a56ad4857ull, 0x721a32d9c4b2ae25ull, 0x00864e0f0cb83e1dull} };

inline constexpr std::array<std::uint64_t, 4> CF_WP_X { {0x98e1cf1a842fb91eull, 0xa57cabc9a5926967ull, 0x90c9342fc9cab280ull, 0x3795af3fa8b1663bull} };

inline constexpr std::array<std::uint64_t, 4> CF_WP_Y { {0xd7dd78d586a33b3dull, 0x4629f81d59ed2efaull, 0x769bf29a0ffbcbbeull, 0x1b6e79ee34fc6e9dull} };

inline constexpr std::array<std::uint64_t, 4> CF_WRE_X { {0x98e1cf1a842fb91eull, 0xa57cabc9a5926967ull, 0x90c9342fc9cab280ull, 0x3795af3fa8b1663bull} };

inline constexpr std::array<std::uint64_t, 4> CF_WRE_Y { {0xd7dd78d586a33b3dull, 0x4629f81d59ed2efaull, 0x769bf29a0ffbcbbeull, 0x1b6e79ee34fc6e9dull} };

} // namespace hsma::golden
