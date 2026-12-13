#pragma once
#include "stdafx.h"
#include <cstring>
#include <array>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <intrin.h>
#include "Memory/memory.h"
#include "Frontend/Windows/LogWindow.h"

/****************************************************
 *													*
 *	pubg_crypt.h - PUBG (TslGame) reflection		*
 *	ciphers. Ported from PUBGEE (games/pubg/sdk/	*
 *	xenuine.h, decrypt.h, offset_internal.h,		*
 *	heap_object.h).									*
 *													*
 *	Every decrypted pointer MUST pass					*
 *	pubg::is_heap_object before it is followed.		*
 *	The WEC backend faults nothing on a wrong		*
 *	read, so a wrong pointer yields plausible		*
 *	garbage instead of an error.					*
 *													*
 *	Status (2026-12-12):								*
 *	 Verified offline: decrypt_default, resolve_class,	*
 *	 decrypt_outer and the name ciphers match PUBGEE	*
 *	 bit for bit over 200k random inputs. The		*
 *	 Xenuine stub is interpreted by pubg::xe (not	*
 *	 run in-process). All 50 Offset_Internal cases	*
 *	 are copied verbatim from PUBGEE (its own encrypt	*
 *	 table is not the exact inverse for the ROL/FOLD	*
 *	 cases, so only the decrypt side is authoritative).	*
 *	 NOT verified against the live game (no binary	*
 *	 dump on disk): the GNames keyed blocks, the	*
 *	 UFunction/UEnum offsets tagged UNVERIFIED, and	*
 *	 every RVA in Offsets.h.						*
 ****************************************************/

#if !PUBG
#error "pubg_crypt.h is PUBG-only"
#endif

namespace pubg
{
	// ------------------------------------------------------------------
	// Heap object validation
	// Alignment is how the cipher is told apart from a live pointer: an
	// unaligned qword is not a UObject, so accepting it skips the decrypt
	// and the next field read lands on an unmapped address.
	// ------------------------------------------------------------------
	inline bool looks_like_destroyed_va(uint64_t p)
	{
		const uint32_t lo = static_cast<uint32_t>(p);
		const uint32_t hi = static_cast<uint32_t>(p >> 32);
		if (hi == 0 && lo >= 0xF0000000u) return true;
		if (lo >= 0xFFFF0000u) return true;
		return false;
	}

	inline bool is_heap_object(uint64_t p)
	{
		if (!p || (p & 7) != 0) return false;
		if (p < 0x40000 || p > 0x7FFFFFFFFFFFULL) return false;
		if ((p & 0xFFFFFF00ULL) == 0) return false;
		if (looks_like_destroyed_va(p)) return false;
		return true;
	}

	// ------------------------------------------------------------------
	// Rotates
	// ------------------------------------------------------------------
	inline uint32_t ror32(uint32_t v, int n) { n &= 31; return (v >> n) | (v << ((32 - n) & 31)); }
	inline uint32_t rol32(uint32_t v, int n) { n &= 31; return (v << n) | (v >> ((32 - n) & 31)); }
	inline uint64_t ror64(uint64_t v, int n) { n &= 63; return (v >> n) | (v << ((64 - n) & 63)); }
	inline uint64_t rol64(uint64_t v, int n) { n &= 63; return (v << n) | (v >> ((64 - n) & 63)); }
	inline uint8_t ror8(uint8_t v, int n) { n &= 7; return static_cast<uint8_t>((v >> n) | (v << ((8 - n) & 7))); }
	inline uint8_t rol8(uint8_t v, int n) { n &= 7; return static_cast<uint8_t>((v << n) | (v >> ((8 - n) & 7))); }

	// ------------------------------------------------------------------
	// Ciphers (2026-12-09 build, IDA base 0x7FF6D87C0000)
	// ------------------------------------------------------------------

	// TEncryptedObjectPtr default key (0x483ECE5B), transcribed from ONE
	// session's stub (2026-12-09). The stub is regenerated on every launch
	// (2026-12-13 live: lea rax,[rip+d]; mov rcx,rdx; add; sub rcx,rax; rol cl;
	// xor; rol cl -- different constants, and the SUB term is the stub's own
	// address), so this is only a last-resort fallback when the stub cannot
	// be emulated. Use decrypt_default (defined below), which runs the stub.
	inline uint64_t decrypt_default_static(uint64_t enc)
	{
		uint64_t v = enc;
		v ^= 0x73C954EFULL;
		v = (v & ~0xFFULL) | rol8(static_cast<uint8_t>(v), 5);
		v ^= 0x2859D8A9ULL;
		v = (v & ~0xFFULL) | rol8(static_cast<uint8_t>(v), 6);
		return v;
	}

	// UObject+0x20 ClassPrivate. t = raw ^ K; cls = ((t & ~7) << 29) ^ ror64(t,3) ^ K2
	inline uint64_t resolve_class(uint64_t raw)
	{
		if (!raw) return 0;
		const uint64_t t = raw ^ 0xA204C0C32A08DA9CULL;
		return ((t & 0xFFFFFFFFFFFFFFF8ULL) << 29) ^ ror64(t, 3) ^ 0xF00C06E6B1F93EB4ULL;
	}

	// UObject+0x18 OuterPrivate.
	inline uint64_t decrypt_outer(uint64_t raw)
	{
		if (!raw) return 0;
		const uint64_t t = raw ^ 0x38E940FF661B9582ULL;
		return (((t << 55) | ((t >> 9) & 0x007FFFFF00000000ULL))
			^ ror64(t, 41))
			^ 0x1F1EA0D7CFE7612AULL;
	}

	// FName ComparisonIndex (UObject+0x08).
	inline uint32_t decrypt_name_index(uint32_t raw)
	{
		const uint32_t x = raw ^ 0x661B9583u;
		return ((x << 11) & 0xFFFF0000u) ^ ror32(x, 5) ^ 0x76DB613Cu;
	}

	// FName Number (UObject+0x0C).
	inline uint32_t decrypt_name_number(uint32_t raw)
	{
		const uint32_t t = raw ^ 0x7EA1BB95u;
		const uint32_t g = ror32(t, 27);
		return g ^ (g << 16) ^ 0x716E7F84u;
	}

	// ------------------------------------------------------------------
	// UProperty::Offset_Internal - 50-way scatter, copied verbatim from
	// PUBGEE games/pubg/sdk/offset_internal.h.
	//   material = b[+0x44] | b[+0x68]<<8 | b[+0x43]<<16 | b[+0x42]<<24
	//   selector = ((prop + 0x40) ^ ((prop + 0x40) >> 16) ^ ((prop+0x40) >> 8)) % 50
	// ------------------------------------------------------------------
	namespace oi_detail
	{
		inline uint32_t SWAP(uint32_t x, unsigned n)
		{
			const uint32_t field = 0xFFu << n;
			return (x & ~(0xFFu | field)) | ((x & 0xFFu) << n) | ((x >> n) & 0xFFu);
		}
		inline uint32_t FOLD(uint32_t x, uint32_t h) { return x ^ (x >> 16) ^ (h << 16); }
		inline uint32_t UNFOLD(uint32_t y, uint32_t h)
		{
			const uint32_t lo = static_cast<uint16_t>(y) ^ (y >> 16) ^ h;
			return (y & 0xFFFF0000u) | lo;
		}
	}

	inline uint32_t decrypt_offset_enc(uint32_t enc, uint32_t key)
	{
		using namespace oi_detail;
		constexpr uint32_t INV_5F356495 = 0x32C446BDu;
		constexpr uint32_t INV_2C9277B5 = 0xCC2BFE9Du;
		constexpr uint32_t INV_FA6DC5F9 = 0xBDF9EC49u;
		constexpr uint32_t INV_CFAAF169 = 0x4364AED9u;
		constexpr uint32_t INV_2C2C57ED = 0xF4ED9DE5u;
		constexpr uint32_t INV_6336BEB9 = 0x38F3E789u;
		constexpr uint32_t INV_05923A07 = 0x420613B7u;

		switch (key)
		{
		case  0: return rol32(enc, 16) ^ 0xFFFF0000u;
		case  1: return rol32(enc - 0x164B3E31u, 16) ^ 0x9EABBC95u;
		case  2: return UNFOLD(SWAP(rol32(enc, 16), 21), 0xBC96);
		case  3: return SWAP(rol32(enc - 0x132BE25Fu, 10), 15);
		case  4: return rol32(SWAP(rol32(enc, 16), 15), 16);
		case  5: return INV_5F356495 * UNFOLD(enc - 0x100C868Du, 0x8F34);
		case  6: return (enc ^ 0x0000FFFFu) - 0x12E1AE39u;
		case  7: return UNFOLD(enc - 0x0CED2ABBu, 0x8D8E) - 0x61544365u;
		case  8: return rol32(enc ^ 0x24F5F344u, 21);
		case  9: return 0x7B585AD0u - enc;
		case 10: return enc ^ 0xBE200B15u;
		case 11: return SWAP(enc, 17) ^ 0x9EAB4360u;
		case 12: return UNFOLD(INV_FA6DC5F9 * (enc ^ 0x0000FFFFu), 0xBCA0);
		case 13: return SWAP(rol32(SWAP(enc, 19), 16), 9);
		case 14: return rol32(enc ^ 0xFFFF0000u, 16);
		case 15: return INV_2C9277B5 * rol32(SWAP(enc, 21), 16);
		case 16: return SWAP(enc - 0x011FF276u, 11) + 0x6154435Cu;
		case 17: return rol32(SWAP(enc, 23), 24) - 0x6154435Bu;
		case 18: return rol32(SWAP(enc - 0x043F4E48u, 21), 11);
		case 19: return ~UNFOLD(SWAP(enc, 9), 0x83AA);
		case 20: return (enc - 0x4B67A743u) ^ 0x0000FFFFu;
		case 21: return UNFOLD(SWAP(enc, 11), 0x8204) ^ 0x9EABBCA9u;
		case 22: return UNFOLD((enc - 0x0A7E05ECu) ^ 0x55220131u, 0xBCAA);
		case 23: return SWAP(0x5E487FA1u - enc, 19);
		case 24: return rol32((enc - 0x0D9D61BEu) ^ 0xEE4CFF8Bu, 16);
		case 25: return INV_CFAAF169 * (enc ^ 0xFFFF0000u);
		case 26: return INV_CFAAF169 * (enc - 0xCF58EEEEu);
		case 27: return (enc ^ 0xFFFF0000u) - 0x61544351u;
		case 28: { const uint32_t t = ~UNFOLD(enc, 0x1962); return rol32(t, 1); }
		case 29: return rol32(enc, 16);
		case 30: return ~UNFOLD(enc, 0x7534) ^ 0x0000FFFFu;
		case 31: return rol32(~enc, 26) ^ 0x9EABBCB3u;
		case 32: return UNFOLD(SWAP(UNFOLD(enc, 0xD106), 11), 0xBCB4);
		case 33: return SWAP(rol32(INV_FA6DC5F9 * enc, 6), 13);
		case 34: return rol32(UNFOLD(enc, 0x2CD8) - 0x13DC08B3u, 16);
		case 35: return INV_6336BEB9 * UNFOLD(INV_2C2C57ED * enc, 0x767A);
		case 36: return UNFOLD(enc, 0x88AA) - 0x195CC711u;
		case 37: return INV_5F356495 * (enc - 0x1A84B3B7u);
		case 38: return rol32(rol32(enc, 5) ^ 0x1E79F401u, 22);
		case 39: return INV_05923A07 * (enc - 0x01D1A7C5u);
		case 40: return INV_5F356495 * rol32(enc, 25) ^ 0x0000FFFFu;
		case 41: return (INV_CFAAF169 * enc) ^ 0x9EAB4342u;
		case 42: return UNFOLD(~rol32(enc, 14), 0xBCBE);
		case 43: return SWAP(rol32(enc ^ 0x2B474A09u, 16), 23);
		case 44: return rol32(~rol32(enc, 3), 16);
		case 45: return INV_2C9277B5 * rol32(enc ^ 0x2E66A5DBu, 28);
		case 46: return SWAP(rol32(enc, 23), 17) + 0x6154433Eu;
		case 47: return rol32(enc ^ 0x318601ADu, 8) - 0x6154433Du;
		case 48: return rol32(rol32(enc, 12) + 0x1C50EBC3u, 12);
		case 49: return ~UNFOLD(enc ^ 0x34A55D7Fu, 0x6AF0);
		}
		return 0xFFFFFFFFu;
	}

	inline uint32_t offset_key(uint64_t prop)
	{
		uint64_t s = prop + 0x40;
		s ^= s >> 16;
		s ^= s >> 8;
		return static_cast<uint32_t>(s % 50);
	}

	inline constexpr uint32_t kOffsetMax = 0x40000;

	// GNames (name pool) geometry.
	inline constexpr uint32_t kGNamesChunkSize = 0x3FB8;  // 16312
	inline constexpr uint32_t kMaxNameIndex    = 8'000'000;
	inline constexpr uint32_t kMaxChunkIndex   = 512;
	inline constexpr uint32_t kNameEntryString = 0x10;    // +0x00 is the enc header

	// Reads the four scatter bytes out of the cached object buffer and decodes
	// them. The selector hashes the *game* address, not the buffer address, so
	// both are passed in.
	inline int32_t decrypt_offset(const uint64_t buffer, const uint64_t gamePtr)
	{
		const auto* b = reinterpret_cast<const uint8_t*>(buffer);
		const uint32_t material = static_cast<uint32_t>(b[0x44])
			| (static_cast<uint32_t>(b[0x68]) << 8)
			| (static_cast<uint32_t>(b[0x43]) << 16)
			| (static_cast<uint32_t>(b[0x42]) << 24);
		const uint32_t p = decrypt_offset_enc(material, offset_key(gamePtr));
		if (p <= kOffsetMax) return static_cast<int32_t>(p);

		// The FOLD-based cases leave their 16-bit hint in the high word instead
		// of the (zero) high word of a small offset: 0xBC96 -> 0xBC96xxxx.
		// Mask only when the high word is one of those hints so garbage cases
		// still fail.
		switch (p >> 16)
		{
		case 0xBC96: case 0x8F34: case 0x8D8E: case 0xBCA0: case 0x83AA:
		case 0x1962: case 0x7534: case 0xBCAA: case 0xD106: case 0xBCB4:
		case 0x2CD8: case 0x767A: case 0xBCBE: case 0x6AF0: case 0x88AA:
			return static_cast<int32_t>(p & 0xFFFFu);
		}
		return -1;
	}


	// ------------------------------------------------------------------
	// Xenuine globals
	// ------------------------------------------------------------------
	inline constexpr uint32_t XeKey_Default      = 0x483ECE5B;
	inline constexpr uint32_t XeKey_UWorld       = 0x483ECE8B;
	inline constexpr uint32_t XeKey_GNames       = 0x483ECEAF;
	inline constexpr uint32_t XeKey_GNamesData   = 0x483ECED8;
	inline constexpr uint32_t XeKey_GNamesChunks = 0x483ECEF4;
	inline constexpr uint32_t XeKey_GNamesEntry  = 0x483ECE43;
	inline constexpr uint32_t XeKey_GNamesHeader = 0x483ECEC7;

	// ------------------------------------------------------------------
	// Xenuine stub emulator
	//
	// Every call site in the game is
	//     mov rax, [slot]; mov rdx, <enc>; mov ecx, <key id>; call rax
	// (OFFSET_XENUINE_DECRYPT is the slot; ~76k such sites in the 12/9 IDB).
	// The stub is in a runtime allocation outside the image (12/9 dump:
	// 0x7FF486FF1CA9), and the stub (or the region behind it) is regenerated,
	// so its exact shape is not something to hardcode.
	//
	// WEC is read-only, so the stub is not executed here. Running it
	// in-process at the game VA (the previous approach) needed RWX pages
	// committed at foreign addresses plus a VEH to mirror pages on fault,
	// and faulted on the entry page itself. Instead the stub is interpreted:
	// a small x86-64 integer emulator runs fn(rcx = key, rdx = enc) on a
	// private register file and stack, fetches code pages from the game on
	// demand (cached), and follows any jmp/jcc/call/ret wherever it lands.
	// This is a superset of the linear "parse XOR/ADD/SUB/ROL out of the
	// first 80 bytes" approach: it handles key dispatch, junk code, far
	// jumps and push/ret tricks without knowing the stub's layout.
	//
	// Unsupported instructions fail the call with the address and bytes
	// (see xe::describe), so a new instruction is a small addition to
	// xe::step. Writes outside the private stack also fail the call: the
	// stub must not change game state.
	// ------------------------------------------------------------------
	namespace xe
	{
		inline constexpr uint64_t kStackBase   = 0x00000DEAD0000000ULL;
		inline constexpr uint64_t kStackSize   = 0x2000;
		inline constexpr uint64_t kRetSentinel = 0x00000DEADBEEF000ULL;
		inline constexpr int      kMaxSteps    = 20000;

		using page_t = std::array<uint8_t, 0x1000>;

		struct code_cache_t
		{
			std::mutex lock;
			std::unordered_map<uint64_t, std::shared_ptr<const page_t>> pages;
		};
		inline code_cache_t& code_cache() { static code_cache_t c; return c; }

		inline void reset_code_cache()
		{
			auto& c = code_cache();
			std::lock_guard<std::mutex> g(c.lock);
			c.pages.clear();
		}

		// Unreadable pages come back all zero from Memory::read; those are not
		// cached so a transient failure does not stick.
		inline std::shared_ptr<const page_t> code_page(uint64_t page)
		{
			auto& c = code_cache();
			{
				std::lock_guard<std::mutex> g(c.lock);
				const auto it = c.pages.find(page);
				if (it != c.pages.end()) return it->second;
			}
			auto p = std::make_shared<page_t>();
			p->fill(0);
			Memory::read(reinterpret_cast<void*>(page), p->data(), p->size());
			bool any = false;
			for (const uint8_t b : *p) { if (b) { any = true; break; } }
			if (!any) return nullptr;
			std::lock_guard<std::mutex> g(c.lock);
			return c.pages.emplace(page, std::move(p)).first->second;
		}

		inline bool fetch_code(uint64_t va, uint8_t* out, size_t n)
		{
			memset(out, 0, n);
			if (va < 0x10000 || va > 0x7FFFFFFFFFFFULL) return false;
			const uint64_t page = va & ~0xFFFULL;
			const auto first = code_page(page);
			if (!first) return false;
			const size_t off = static_cast<size_t>(va - page);
			const size_t inFirst = (std::min)(n, static_cast<size_t>(0x1000 - off));
			memcpy(out, first->data() + off, inFirst);
			if (inFirst < n)
				if (const auto second = code_page(page + 0x1000))
					memcpy(out + inFirst, second->data(), n - inFirst);
			return true;
		}

		enum : int { RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI };

		struct cpu
		{
			uint64_t r[16]{};
			uint64_t rip = 0;
			bool cf = false, pf = false, zf = false, sf = false, of = false;
			uint8_t stack[kStackSize]{};
		};

		inline uint64_t size_mask(int sz) { return sz >= 8 ? ~0ULL : ((1ULL << (sz * 8)) - 1); }
		inline uint64_t sign_bit(int sz) { return 1ULL << (sz * 8 - 1); }
		inline uint64_t sext(uint64_t v, int sz)
		{
			if (sz >= 8) return v;
			const uint64_t m = size_mask(sz);
			v &= m;
			return (v & sign_bit(sz)) ? (v | ~m) : v;
		}

		// Byte registers: without any REX prefix, 4-7 are AH/CH/DH/BH.
		inline uint64_t get_reg(const cpu& c, int idx, int sz, bool rex)
		{
			if (sz == 1 && !rex && idx >= 4 && idx < 8) return (c.r[idx - 4] >> 8) & 0xFF;
			return c.r[idx] & size_mask(sz);
		}

		inline void set_reg(cpu& c, int idx, int sz, bool rex, uint64_t v)
		{
			switch (sz)
			{
			case 8: c.r[idx] = v; break;
			case 4: c.r[idx] = v & 0xFFFFFFFFULL; break; // 32-bit writes zero-extend
			case 2: c.r[idx] = (c.r[idx] & ~0xFFFFULL) | (v & 0xFFFF); break;
			default:
				if (!rex && idx >= 4 && idx < 8)
					c.r[idx - 4] = (c.r[idx - 4] & ~0xFF00ULL) | ((v & 0xFF) << 8);
				else
					c.r[idx] = (c.r[idx] & ~0xFFULL) | (v & 0xFF);
				break;
			}
		}

		inline bool in_stack(uint64_t a, int sz) { return a >= kStackBase && a + sz <= kStackBase + kStackSize; }

		// Reads of game data (e.g. a key table) go to the game, uncached.
		inline bool mem_read(const cpu& c, uint64_t a, int sz, uint64_t& v)
		{
			v = 0;
			if (in_stack(a, sz)) { memcpy(&v, c.stack + (a - kStackBase), sz); return true; }
			if (a < 0x10000 || a > 0x7FFFFFFFFFFFULL) return false;
			Memory::read(reinterpret_cast<void*>(a), &v, sz);
			return true;
		}

		inline bool mem_write(cpu& c, uint64_t a, int sz, uint64_t v)
		{
			if (!in_stack(a, sz)) return false;
			memcpy(c.stack + (a - kStackBase), &v, sz);
			return true;
		}

		inline bool push(cpu& c, uint64_t v) { c.r[RSP] -= 8; return mem_write(c, c.r[RSP], 8, v); }
		inline bool pop(cpu& c, uint64_t& v)
		{
			if (!in_stack(c.r[RSP], 8)) return false;
			mem_read(c, c.r[RSP], 8, v);
			c.r[RSP] += 8;
			return true;
		}

		inline void set_szp(cpu& c, uint64_t res, int sz)
		{
			res &= size_mask(sz);
			c.zf = res == 0;
			c.sf = (res & sign_bit(sz)) != 0;
			uint8_t x = static_cast<uint8_t>(res);
			x ^= x >> 4; x ^= x >> 2; x ^= x >> 1;
			c.pf = (x & 1) == 0;
		}

		// 0 ADD, 1 OR, 2 ADC, 3 SBB, 4 AND, 5 SUB, 6 XOR, 7 CMP
		inline uint64_t alu(cpu& c, int op, uint64_t a, uint64_t b, int sz)
		{
			const uint64_t m = size_mask(sz), s = sign_bit(sz);
			a &= m; b &= m;
			uint64_t r = 0;
			switch (op)
			{
			case 0: case 2:
			{
				const uint64_t k = (op == 2 && c.cf) ? 1 : 0;
				r = (a + b + k) & m;
				c.cf = k ? (r <= a) : (r < a);
				c.of = ((a ^ r) & (b ^ r) & s) != 0;
				break;
			}
			case 3: case 5: case 7:
			{
				const uint64_t k = (op == 3 && c.cf) ? 1 : 0;
				r = (a - b - k) & m;
				c.cf = a < b || (k && a == b);
				c.of = ((a ^ b) & (a ^ r) & s) != 0;
				break;
			}
			case 1: r = a | b; c.cf = c.of = false; break;
			case 4: r = a & b; c.cf = c.of = false; break;
			default: r = a ^ b; c.cf = c.of = false; break;
			}
			set_szp(c, r, sz);
			return r;
		}

		// Group 2: 0 ROL, 1 ROR, 4 SHL, 5 SHR, 6 SAL, 7 SAR. RCL/RCR unsupported.
		inline bool shift(cpu& c, int op, uint64_t a, unsigned cnt, int sz, uint64_t& r)
		{
			const unsigned bits = static_cast<unsigned>(sz * 8);
			const uint64_t m = size_mask(sz), s = sign_bit(sz);
			a &= m;
			cnt &= (sz == 8) ? 63u : 31u;
			r = a;
			if (op == 2 || op == 3) return false;
			if (cnt == 0) return true; // no flags change
			switch (op)
			{
			case 0:
			{
				const unsigned n = cnt % bits;
				r = n ? (((a << n) | (a >> (bits - n))) & m) : a;
				c.cf = (r & 1) != 0;
				c.of = ((r & s) != 0) != c.cf;
				return true;
			}
			case 1:
			{
				const unsigned n = cnt % bits;
				r = n ? (((a >> n) | (a << (bits - n))) & m) : a;
				c.cf = (r & s) != 0;
				c.of = ((r & s) != 0) != ((r & (s >> 1)) != 0);
				return true;
			}
			case 4: case 6:
				c.cf = cnt <= bits ? ((a >> (bits - cnt)) & 1) != 0 : false;
				r = cnt < bits ? ((a << cnt) & m) : 0;
				c.of = ((r & s) != 0) != c.cf;
				set_szp(c, r, sz);
				return true;
			case 5:
				c.cf = cnt <= bits ? ((a >> (cnt - 1)) & 1) != 0 : false;
				r = cnt < bits ? (a >> cnt) : 0;
				c.of = (a & s) != 0;
				set_szp(c, r, sz);
				return true;
			default: // 7 SAR
			{
				const int64_t v = static_cast<int64_t>(sext(a, sz));
				c.cf = ((v >> (cnt - 1)) & 1) != 0;
				r = static_cast<uint64_t>(v >> cnt) & m;
				c.of = false;
				set_szp(c, r, sz);
				return true;
			}
			}
		}

		inline uint64_t imul(cpu& c, uint64_t a, uint64_t b, int sz)
		{
			const int64_t sa = static_cast<int64_t>(sext(a, sz)), sb = static_cast<int64_t>(sext(b, sz));
			uint64_t r = 0;
			bool ovf = false;
			if (sz == 8)
			{
				int64_t hi = 0;
				const int64_t lo = _mul128(sa, sb, &hi);
				r = static_cast<uint64_t>(lo);
				ovf = hi != (lo >> 63);
			}
			else
			{
				const int64_t full = sa * sb;
				r = static_cast<uint64_t>(full) & size_mask(sz);
				ovf = static_cast<int64_t>(sext(r, sz)) != full;
			}
			set_szp(c, r, sz);
			c.cf = c.of = ovf;
			return r;
		}

		inline bool cond(const cpu& c, int cc)
		{
			bool r = false;
			switch (cc >> 1)
			{
			case 0: r = c.of; break;
			case 1: r = c.cf; break;
			case 2: r = c.zf; break;
			case 3: r = c.cf || c.zf; break;
			case 4: r = c.sf; break;
			case 5: r = c.pf; break;
			case 6: r = c.sf != c.of; break;
			default: r = c.zf || (c.sf != c.of); break;
			}
			return (cc & 1) ? !r : r;
		}

		struct modrm_t
		{
			int reg = 0, rm = 0;  // reg includes REX.R, rm includes REX.B
			bool mem = false;
			bool rip = false;     // ea still needs + next rip
			uint64_t ea = 0;
		};

		inline int decode_modrm(const cpu& c, const uint8_t* p, uint8_t rex, modrm_t& o)
		{
			const uint8_t m = p[0];
			int n = 1;
			const int mod = m >> 6;
			o.reg = ((m >> 3) & 7) | ((rex & 4) ? 8 : 0);
			o.rm = m & 7;
			o.rip = false;
			o.ea = 0;
			if (mod == 3)
			{
				o.mem = false;
				o.rm |= (rex & 1) ? 8 : 0;
				return n;
			}
			o.mem = true;
			if (o.rm == 4)
			{
				const uint8_t sib = p[n++];
				const int index = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0);
				const int base = (sib & 7) | ((rex & 1) ? 8 : 0);
				if (index != 4) o.ea += c.r[index] << (sib >> 6);
				if ((sib & 7) == 5 && mod == 0)
				{
					int32_t d; memcpy(&d, p + n, 4); n += 4;
					o.ea += static_cast<uint64_t>(static_cast<int64_t>(d));
				}
				else
					o.ea += c.r[base];
			}
			else if (o.rm == 5 && mod == 0)
			{
				int32_t d; memcpy(&d, p + n, 4); n += 4;
				o.ea = static_cast<uint64_t>(static_cast<int64_t>(d));
				o.rip = true;
			}
			else
				o.ea = c.r[o.rm | ((rex & 1) ? 8 : 0)];

			if (mod == 1) { o.ea += sext(p[n], 1); n += 1; }
			else if (mod == 2) { int32_t d; memcpy(&d, p + n, 4); n += 4; o.ea += static_cast<uint64_t>(static_cast<int64_t>(d)); }
			return n;
		}

		enum class step_t { next, done, fail };

		inline step_t step(cpu& c, const char*& why)
		{
			uint8_t p[32];
			if (!fetch_code(c.rip, p, sizeof(p))) { why = "code page unreadable"; return step_t::fail; }

			int i = 0;
			bool o16 = false;
			for (; i < 8; i++)
			{
				const uint8_t b = p[i];
				if (b == 0x66) { o16 = true; continue; }
				// rep/repne (rep ret, pause) and the null segment overrides
				if (b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x3E || b == 0x26 || b == 0x36) continue;
				break;
			}
			uint8_t rex = 0;
			if (p[i] >= 0x40 && p[i] <= 0x4F) rex = p[i++];
			const bool R = rex != 0;
			const int osz = (rex & 8) ? 8 : (o16 ? 2 : 4);
			const uint8_t op = p[i++];

			modrm_t mr{};
			uint64_t next = 0;
			auto modrm = [&] { i += decode_modrm(c, p + i, rex, mr); };
			auto fin = [&] { next = c.rip + i; if (mr.rip) mr.ea += next; };
			auto imm8 = [&]() -> uint64_t { return sext(p[i++], 1); };
			auto imm32 = [&]() -> uint64_t { int32_t v; memcpy(&v, p + i, 4); i += 4; return static_cast<uint64_t>(static_cast<int64_t>(v)); };
			auto immz = [&]() -> uint64_t
			{
				if (osz == 2) { uint16_t v; memcpy(&v, p + i, 2); i += 2; return v; }
				return imm32();
			};
			auto rm_read = [&](int sz, uint64_t& v) -> bool
			{
				if (!mr.mem) { v = get_reg(c, mr.rm, sz, R); return true; }
				return mem_read(c, mr.ea, sz, v);
			};
			auto rm_write = [&](int sz, uint64_t v) -> bool
			{
				if (!mr.mem) { set_reg(c, mr.rm, sz, R, v); return true; }
				return mem_write(c, mr.ea, sz, v);
			};
			auto go = [&](uint64_t target) { c.rip = target; return step_t::next; };
			auto fail = [&](const char* w) { why = w; return step_t::fail; };

			// ALU r/m,r | r,r/m | acc,imm (ADD OR ADC SBB AND SUB XOR CMP)
			if (op < 0x40 && (op & 7) < 6)
			{
				const int aop = op >> 3, form = op & 7;
				if (form < 4)
				{
					const int sz = (form & 1) ? osz : 1;
					modrm(); fin();
					uint64_t a = 0, b = 0;
					if (form < 2)
					{
						if (!rm_read(sz, a)) return fail("bad memory read");
						b = get_reg(c, mr.reg, sz, R);
						const uint64_t r = alu(c, aop, a, b, sz);
						if (aop != 7 && !rm_write(sz, r)) return fail("write outside the private stack");
					}
					else
					{
						a = get_reg(c, mr.reg, sz, R);
						if (!rm_read(sz, b)) return fail("bad memory read");
						const uint64_t r = alu(c, aop, a, b, sz);
						if (aop != 7) set_reg(c, mr.reg, sz, R, r);
					}
				}
				else
				{
					const int sz = form == 4 ? 1 : osz;
					const uint64_t b = form == 4 ? p[i++] : immz();
					fin();
					const uint64_t r = alu(c, aop, get_reg(c, RAX, sz, R), b, sz);
					if (aop != 7) set_reg(c, RAX, sz, R, r);
				}
				return go(next);
			}

			if ((op >= 0x50 && op <= 0x5F) || op == 0x68 || op == 0x6A)
				if (o16) return fail("16-bit push/pop");

			if (op >= 0x50 && op <= 0x57)
			{
				fin();
				if (!push(c, c.r[(op & 7) | ((rex & 1) << 3)])) return fail("stack overflow");
				return go(next);
			}
			if (op >= 0x58 && op <= 0x5F)
			{
				fin();
				uint64_t v = 0;
				if (!pop(c, v)) return fail("stack underflow");
				c.r[(op & 7) | ((rex & 1) << 3)] = v;
				return go(next);
			}

			switch (op)
			{
			case 0x63: // movsxd
			{
				modrm(); fin();
				uint64_t v = 0;
				if (!rm_read(4, v)) return fail("bad memory read");
				set_reg(c, mr.reg, osz, R, sext(v, 4));
				return go(next);
			}
			case 0x68: case 0x6A: // push imm
			{
				const uint64_t v = op == 0x68 ? imm32() : imm8();
				fin();
				if (!push(c, v)) return fail("stack overflow");
				return go(next);
			}
			case 0x69: case 0x6B: // imul r, r/m, imm
			{
				modrm();
				const uint64_t b = op == 0x69 ? immz() : imm8();
				fin();
				uint64_t a = 0;
				if (!rm_read(osz, a)) return fail("bad memory read");
				set_reg(c, mr.reg, osz, R, imul(c, a, b, osz));
				return go(next);
			}
			case 0x80: case 0x81: case 0x83: // group 1 r/m, imm
			{
				const int sz = op == 0x80 ? 1 : osz;
				modrm();
				const uint64_t b = op == 0x81 ? immz() : imm8();
				fin();
				uint64_t a = 0;
				if (!rm_read(sz, a)) return fail("bad memory read");
				const int aop = mr.reg & 7;
				const uint64_t r = alu(c, aop, a, b, sz);
				if (aop != 7 && !rm_write(sz, r)) return fail("write outside the private stack");
				return go(next);
			}
			case 0x84: case 0x85: // test r/m, r
			{
				const int sz = op == 0x84 ? 1 : osz;
				modrm(); fin();
				uint64_t a = 0;
				if (!rm_read(sz, a)) return fail("bad memory read");
				alu(c, 4, a, get_reg(c, mr.reg, sz, R), sz);
				return go(next);
			}
			case 0x86: case 0x87: // xchg r/m, r
			{
				const int sz = op == 0x86 ? 1 : osz;
				modrm(); fin();
				uint64_t a = 0;
				if (!rm_read(sz, a)) return fail("bad memory read");
				const uint64_t b = get_reg(c, mr.reg, sz, R);
				if (!rm_write(sz, b)) return fail("write outside the private stack");
				set_reg(c, mr.reg, sz, R, a);
				return go(next);
			}
			case 0x88: case 0x89: // mov r/m, r
			{
				const int sz = op == 0x88 ? 1 : osz;
				modrm(); fin();
				if (!rm_write(sz, get_reg(c, mr.reg, sz, R))) return fail("write outside the private stack");
				return go(next);
			}
			case 0x8A: case 0x8B: // mov r, r/m
			{
				const int sz = op == 0x8A ? 1 : osz;
				modrm(); fin();
				uint64_t v = 0;
				if (!rm_read(sz, v)) return fail("bad memory read");
				set_reg(c, mr.reg, sz, R, v);
				return go(next);
			}
			case 0x8D: // lea
			{
				modrm(); fin();
				if (!mr.mem) return fail("lea with a register operand");
				set_reg(c, mr.reg, osz, R, mr.ea);
				return go(next);
			}
			case 0x8F: // pop r/m
			{
				modrm(); fin();
				uint64_t v = 0;
				if (!pop(c, v)) return fail("stack underflow");
				if (!rm_write(8, v)) return fail("write outside the private stack");
				return go(next);
			}
			case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
			{
				fin();
				const int idx = (op & 7) | ((rex & 1) << 3);
				if (idx != RAX) // 0x90 without REX.B is nop
				{
					const uint64_t a = get_reg(c, RAX, osz, R), b = get_reg(c, idx, osz, R);
					set_reg(c, RAX, osz, R, b);
					set_reg(c, idx, osz, R, a);
				}
				return go(next);
			}
			case 0x98: // cbw/cwde/cdqe
				fin();
				set_reg(c, RAX, osz, R, sext(c.r[RAX], osz / 2));
				return go(next);
			case 0x99: // cwd/cdq/cqo
				fin();
				set_reg(c, RDX, osz, R, (get_reg(c, RAX, osz, R) & sign_bit(osz)) ? ~0ULL : 0);
				return go(next);
			case 0x9C: // pushfq
			{
				fin();
				const uint64_t f = 2 | (c.cf ? 1 : 0) | (c.pf ? 4 : 0) | (c.zf ? 0x40 : 0) | (c.sf ? 0x80 : 0) | (c.of ? 0x800 : 0);
				if (!push(c, f)) return fail("stack overflow");
				return go(next);
			}
			case 0x9D: // popfq
			{
				fin();
				uint64_t f = 0;
				if (!pop(c, f)) return fail("stack underflow");
				c.cf = f & 1; c.pf = (f & 4) != 0; c.zf = (f & 0x40) != 0; c.sf = (f & 0x80) != 0; c.of = (f & 0x800) != 0;
				return go(next);
			}
			case 0xA8: case 0xA9: // test acc, imm
			{
				const int sz = op == 0xA8 ? 1 : osz;
				const uint64_t b = op == 0xA8 ? p[i++] : immz();
				fin();
				alu(c, 4, get_reg(c, RAX, sz, R), b, sz);
				return go(next);
			}
			case 0xC0: case 0xC1: case 0xD0: case 0xD1: case 0xD2: case 0xD3: // group 2
			{
				const int sz = (op & 1) ? osz : 1;
				modrm();
				const unsigned cnt = op <= 0xC1 ? p[i++] : (op <= 0xD1 ? 1u : static_cast<unsigned>(c.r[RCX] & 0xFF));
				fin();
				uint64_t a = 0, r = 0;
				if (!rm_read(sz, a)) return fail("bad memory read");
				if (!shift(c, mr.reg & 7, a, cnt, sz, r)) return fail("rcl/rcr");
				if (!rm_write(sz, r)) return fail("write outside the private stack");
				return go(next);
			}
			case 0xC2: case 0xC3: // ret
			{
				uint16_t extra = 0;
				if (op == 0xC2) memcpy(&extra, p + i, 2);
				uint64_t t = 0;
				if (!pop(c, t)) return fail("stack underflow");
				c.r[RSP] += extra;
				if (t == kRetSentinel) return step_t::done;
				return go(t);
			}
			case 0xC6: case 0xC7: // mov r/m, imm
			{
				const int sz = op == 0xC6 ? 1 : osz;
				modrm();
				const uint64_t v = op == 0xC6 ? p[i++] : immz();
				fin();
				if (!rm_write(sz, v)) return fail("write outside the private stack");
				return go(next);
			}
			case 0xC9: // leave
			{
				fin();
				c.r[RSP] = c.r[RBP];
				uint64_t v = 0;
				if (!pop(c, v)) return fail("stack underflow");
				c.r[RBP] = v;
				return go(next);
			}
			case 0xE8: // call rel32
			{
				const uint64_t d = imm32();
				fin();
				if (!push(c, next)) return fail("stack overflow");
				return go(next + d);
			}
			case 0xE9: { const uint64_t d = imm32(); fin(); return go(next + d); }
			case 0xEB: { const uint64_t d = imm8(); fin(); return go(next + d); }
			case 0xF5: fin(); c.cf = !c.cf; return go(next);
			case 0xF8: fin(); c.cf = false; return go(next);
			case 0xF9: fin(); c.cf = true; return go(next);
			case 0xFC: case 0xFD: fin(); return go(next); // cld/std: no string ops supported
			case 0xF6: case 0xF7: // group 3
			{
				const int sz = op == 0xF6 ? 1 : osz;
				modrm();
				const int sub = mr.reg & 7;
				uint64_t b = 0;
				if (sub < 2) b = op == 0xF6 ? p[i++] : immz();
				fin();
				uint64_t a = 0;
				if (!rm_read(sz, a)) return fail("bad memory read");
				switch (sub)
				{
				case 0: case 1: alu(c, 4, a, b, sz); return go(next);
				case 2: if (!rm_write(sz, ~a)) return fail("write outside the private stack"); return go(next);
				case 3:
				{
					const uint64_t r = alu(c, 5, 0, a, sz);
					if (!rm_write(sz, r)) return fail("write outside the private stack");
					return go(next);
				}
				default: return fail("mul/div");
				}
			}
			case 0xFE: case 0xFF: // group 4/5
			{
				const int sz = op == 0xFE ? 1 : osz;
				modrm(); fin();
				const int sub = mr.reg & 7;
				if (sub <= 1)
				{
					uint64_t a = 0;
					if (!rm_read(sz, a)) return fail("bad memory read");
					const bool keepCf = c.cf;
					const uint64_t r = alu(c, sub == 0 ? 0 : 5, a, 1, sz);
					c.cf = keepCf;
					if (!rm_write(sz, r)) return fail("write outside the private stack");
					return go(next);
				}
				if (op == 0xFF && (sub == 2 || sub == 4 || sub == 6))
				{
					uint64_t t = 0;
					if (!rm_read(8, t)) return fail("bad memory read");
					if (sub == 4) return go(t);
					if (sub == 2 && !push(c, next)) return fail("stack overflow");
					if (sub == 6) { if (!push(c, t)) return fail("stack overflow"); return go(next); }
					return go(t);
				}
				return fail("unsupported FE/FF form");
			}
			case 0x0F:
			{
				const uint8_t op2 = p[i++];
				if (op2 == 0x1F) { modrm(); fin(); return go(next); } // multi-byte nop
				if (op2 >= 0x40 && op2 <= 0x4F) // cmovcc
				{
					modrm(); fin();
					uint64_t v = 0;
					if (!rm_read(osz, v)) return fail("bad memory read");
					set_reg(c, mr.reg, osz, R, cond(c, op2 & 15) ? v : get_reg(c, mr.reg, osz, R));
					return go(next);
				}
				if (op2 >= 0x80 && op2 <= 0x8F) // jcc rel32
				{
					const uint64_t d = imm32();
					fin();
					return go(cond(c, op2 & 15) ? next + d : next);
				}
				if (op2 >= 0x90 && op2 <= 0x9F) // setcc
				{
					modrm(); fin();
					if (!rm_write(1, cond(c, op2 & 15) ? 1 : 0)) return fail("write outside the private stack");
					return go(next);
				}
				if (op2 == 0xAF) // imul r, r/m
				{
					modrm(); fin();
					uint64_t b = 0;
					if (!rm_read(osz, b)) return fail("bad memory read");
					set_reg(c, mr.reg, osz, R, imul(c, get_reg(c, mr.reg, osz, R), b, osz));
					return go(next);
				}
				if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) // movzx/movsx
				{
					const int ssz = (op2 & 1) ? 2 : 1;
					modrm(); fin();
					uint64_t v = 0;
					if (!rm_read(ssz, v)) return fail("bad memory read");
					set_reg(c, mr.reg, osz, R, op2 >= 0xBE ? sext(v, ssz) : v);
					return go(next);
				}
				if (op2 >= 0xC8 && op2 <= 0xCF) // bswap
				{
					fin();
					const int idx = (op2 & 7) | ((rex & 1) << 3);
					if (osz == 8) c.r[idx] = _byteswap_uint64(c.r[idx]);
					else c.r[idx] = _byteswap_ulong(static_cast<unsigned long>(c.r[idx]));
					return go(next);
				}
				return fail("unsupported 0F opcode");
			}
			default:
				break;
			}

			if (op >= 0x70 && op <= 0x7F) // jcc rel8
			{
				const uint64_t d = imm8();
				fin();
				return go(cond(c, op & 15) ? next + d : next);
			}
			if (op >= 0xB0 && op <= 0xB7) // mov r8, imm8
			{
				const uint64_t v = p[i++];
				fin();
				set_reg(c, (op & 7) | ((rex & 1) << 3), 1, R, v);
				return go(next);
			}
			if (op >= 0xB8 && op <= 0xBF) // mov r, imm32/imm64
			{
				uint64_t v = 0;
				if (osz == 8) { memcpy(&v, p + i, 8); i += 8; }
				else v = immz();
				fin();
				set_reg(c, (op & 7) | ((rex & 1) << 3), osz, R, v);
				return go(next);
			}
			return fail(op == 0xCC ? "int3" : "unsupported opcode");
		}

		struct result_t
		{
			bool ok = false;
			uint64_t value = 0;
			int steps = 0;
			uint64_t failRip = 0;
			const char* why = nullptr;
			uint8_t failBytes[16]{};
		};

		// Runs fn(rcx = key, rdx = enc) and returns rax. If 'trace' is set it
		// receives one "address: bytes" line per executed instruction.
		inline result_t run(uint64_t fn, uint64_t key, uint64_t enc, std::vector<std::string>* trace = nullptr)
		{
			result_t res{};
			if (!fn) { res.why = "no stub address"; return res; }

			static thread_local cpu c;
			for (auto& r : c.r) r = 0;
			c.cf = c.pf = c.zf = c.sf = c.of = false;
			c.r[RCX] = key;
			c.r[RDX] = enc;
			c.r[RSP] = kStackBase + kStackSize - 0x100; // room above for home space
			push(c, kRetSentinel);
			c.rip = fn;

			for (int n = 0; n < kMaxSteps; n++)
			{
				const uint64_t at = c.rip;
				if (trace)
				{
					uint8_t b[12];
					fetch_code(at, b, sizeof(b));
					char line[128];
					int k = snprintf(line, sizeof(line), "%016llX:", static_cast<unsigned long long>(at));
					for (const uint8_t x : b)
						k += snprintf(line + k, sizeof(line) - k, " %02X", x);
					trace->emplace_back(line);
				}
				const char* why = nullptr;
				const step_t s = step(c, why);
				if (s == step_t::done)
				{
					res.ok = true;
					res.value = c.r[RAX];
					res.steps = n + 1;
					return res;
				}
				if (s == step_t::fail)
				{
					res.why = why ? why : "unknown";
					res.failRip = at;
					res.steps = n;
					fetch_code(at, res.failBytes, sizeof(res.failBytes));
					return res;
				}
			}
			res.why = "step limit reached";
			res.failRip = c.rip;
			res.steps = kMaxSteps;
			return res;
		}

		inline std::string describe(const result_t& r)
		{
			char buf[256];
			int k = snprintf(buf, sizeof(buf), "%s at 0x%016llX after %d steps, bytes:",
				r.why ? r.why : "ok", static_cast<unsigned long long>(r.failRip), r.steps);
			for (const uint8_t x : r.failBytes)
				k += snprintf(buf + k, sizeof(buf) - k, " %02X", x);
			return buf;
		}

		// One warning per key so a broken stub does not flood the log.
		inline void log_failure_once(const result_t& r, uint32_t key)
		{
			static std::mutex m;
			static std::unordered_set<uint32_t> seen;
			{
				std::lock_guard<std::mutex> g(m);
				if (!seen.insert(key).second) return;
			}
			windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_WARNING, "PUBGCRYPT",
				"Xenuine emulation failed for key 0x%X: %s", key, describe(r).c_str());
		}
	}

	// Cached stub address, resolved once by EngineCore.
	inline uint64_t g_decrypt_stub = 0;

	// Locates the decrypt stub from OFFSET_XENUINE_DECRYPT (base + RVA) and
	// drops code pages cached for a previous stub.
	inline uint64_t read_decrypt_stub(uint64_t offsetAddress)
	{
		if (!offsetAddress) return 0;
		xe::reset_code_cache();
		return Memory::read<uint64_t>(offsetAddress);
	}

	// Game image size from its PE header; 0 if the header is unreadable or
	// scrubbed.
	inline uint64_t game_image_size(uint64_t base)
	{
		if (!base) return 0;
		const auto lfanew = Memory::read<uint32_t>(base + 0x3C);
		if (!lfanew || lfanew > 0x1000) return 0;
		if (Memory::read<uint32_t>(base + lfanew) != 0x4550) return 0; // "PE\0\0"
		const auto size = Memory::read<uint32_t>(base + lfanew + 0x50);
		if (size < 0x100000 || size > 0x40000000) return 0;
		return size;
	}

	// The generated decrypt stub has always been a runtime allocation outside
	// the image (2026-09, -10 and -12-09 dumps: 0x7FF4...). Until the
	// protector initializes it, the slot points at a bootstrap function inside
	// the image (2026-12-13 live: RVA 0x1C1AB7B0, seg013, ignores rcx/rdx).
	// Returns true when the slot still holds that in-image pointer.
	inline bool stub_is_uninitialized(uint64_t stub, uint64_t base, uint64_t imageSize)
	{
		if (!stub || !base) return false;
		const uint64_t size = imageSize ? imageSize : 0x1DC54000; // 12/9 SizeOfImage
		return stub >= base && stub < base + size;
	}

	// What the game's `call [slot]` returns for (key, enc). False if the stub
	// could not be emulated (logged once per key).
	inline bool xe_call(uint64_t stub, uint32_t key, uint64_t enc, uint64_t& out)
	{
		const auto r = xe::run(stub, key, enc);
		if (!r.ok)
		{
			xe::log_failure_once(r, key);
			return false;
		}
		out = r.value;
		return true;
	}

	// Default-key decrypt (GObjects global, object items, GNames chunk/entry
	// slots, every plain TEncryptedObjectPtr field): the live stub, emulated.
	// Falls back to the transcribed block only if there is no stub yet or the
	// emulation fails (logged once).
	inline uint64_t decrypt_default(uint64_t enc)
	{
		uint64_t v = 0;
		if (g_decrypt_stub && xe_call(g_decrypt_stub, XeKey_Default, enc, v))
			return v;
		return decrypt_default_static(enc);
	}

	// Per-key pointer decrypt with heap validation. Emulated stub first (same
	// order as PUBGEE PtrWithKey: decrypt first, raw only as the fallback),
	// then the default key, then the raw value.
	inline uint64_t decrypt_ptr_keyed(uint64_t stub, uint32_t key, uint64_t raw)
	{
		if (!raw) return 0;
		uint64_t v = 0;
		if (xe_call(stub, key, raw, v) && is_heap_object(v))
			return v;
		v = decrypt_default(raw);
		if (is_heap_object(v)) return v;
		return is_heap_object(raw) ? raw : 0;
	}
	// Encrypted TEncryptedObjectPtr field. Decrypt first (PUBGEE Xenuine::Ptr
	// order), keep the raw value if it already is a live pointer. Returns 0
	// when neither is a heap object.
	inline uint64_t decrypt_field_ptr(uint64_t raw)
	{
		if (!raw) return 0;
		const uint64_t dec = decrypt_default(raw);
		if (is_heap_object(dec)) return dec;
		return is_heap_object(raw) ? raw : 0;
	}

	// Plain object-to-object field (UField::Next, UStruct::SuperStruct and
	// ::Children are not encrypted). Plain first, decrypt as the fallback.
	inline uint64_t plain_field_ptr(uint64_t raw)
	{
		if (!raw) return 0;
		if (is_heap_object(raw)) return raw;
		const uint64_t dec = decrypt_default(raw);
		return is_heap_object(dec) ? dec : 0;
	}
}
