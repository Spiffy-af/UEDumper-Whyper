#pragma once
#include "stdafx.h"
#include <cstring>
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
 *	 bit for bit over 200k random inputs; the stub	*
 *	 emulator selects and replays a synthetic key	*
 *	 dispatch correctly. All 50 Offset_Internal cases	*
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

	// TEncryptedObjectPtr default key (0x483ECE5B). GObjects global and every
	// plain object-to-object field. Ops are the runtime stub's default block.
	inline uint64_t decrypt_default(uint64_t enc)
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
	// Key-dispatched stub replay
	//
	// The decrypt slot (OFFSET_XENUINE_DECRYPT) holds a pointer to a stub that
	// dispatches on ecx and applies one XOR/ADD/SUB/ROL block per key. The
	// stub is read out of the game and walked once per key; the resulting op
	// list is replayed locally, which avoids needing a code-call path.
	//
	// If the walk fails (new stub shape, unmapped slot) the caller falls back
	// to the hardcoded default-key block, which is the only one transcribed
	// from the 2026-12-09 image.
	// ------------------------------------------------------------------
	struct op
	{
		enum type_t : uint8_t { XOR, ADD, SUB, ROL8, ROR8, ROL64, ROR64 };
		type_t type = XOR;
		uint64_t val = 0;
	};

	struct op_list
	{
		std::vector<op> ops{};
		bool valid = false;
		bool hardcoded = false;
	};

	inline void apply_ops(const op_list& list, uint64_t& v)
	{
		for (const auto& o : list.ops)
		{
			switch (o.type)
			{
			case op::XOR:   v ^= o.val; break;
			case op::ADD:   v += o.val; break;
			case op::SUB:   v -= o.val; break;
			case op::ROL8:  v = (v & ~0xFFULL) | rol8(static_cast<uint8_t>(v), static_cast<int>(o.val)); break;
			case op::ROR8:  v = (v & ~0xFFULL) | ror8(static_cast<uint8_t>(v), static_cast<int>(o.val)); break;
			case op::ROL64: v = rol64(v, static_cast<int>(o.val & 63)); break;
			case op::ROR64: v = ror64(v, static_cast<int>(o.val & 63)); break;
			}
		}
	}

	// Walks the dispatch chain at 'stub' and collects the block that runs for
	// 'key'. Returns false when an instruction shape is not understood.
	inline bool extract_ops(uint64_t stub, uint32_t key, op_list& out)
	{
		out.ops.clear();
		out.valid = false;
		if (!stub) return false;

		constexpr int kRead = 512;
		uint8_t code[kRead] = {};
		Memory::read(reinterpret_cast<void*>(stub), code, kRead);
		if (!code[0]) return false;

		intptr_t ip = 0;
		uint64_t rax = 0;
		int steps = 0;

		auto u32 = [&](intptr_t at) { uint32_t v; memcpy(&v, code + at, 4); return v; };
		auto s32 = [&](intptr_t at) { int32_t v; memcpy(&v, code + at, 4); return v; };
		auto take_branch = [&](intptr_t next, intptr_t target, bool cond) {
			ip = cond ? next : target;
		};

		while (ip >= 0 && ip < kRead - 8 && ++steps < 512)
		{
			const uint8_t* p = code + ip;

			if (p[0] == 0xC3) { out.valid = !out.ops.empty(); return out.valid; }

			// LEA RAX, [RIP+disp32]
			if (p[0] == 0x48 && p[1] == 0x8D && p[2] == 0x05)
			{
				rax = stub + static_cast<uint64_t>(ip + 7 + s32(ip + 3));
				ip += 7;
				continue;
			}
			// SUB RCX, RAX
			if (p[0] == 0x48 && p[1] == 0x29 && p[2] == 0xC1)
			{
				out.ops.push_back({ op::SUB, rax });
				ip += 3;
				continue;
			}
			// XOR/ADD/SUB RCX, imm32
			if (p[0] == 0x48 && p[1] == 0x81)
			{
				const uint64_t imm = static_cast<uint64_t>(static_cast<int64_t>(s32(ip + 3)));
				if (p[2] == 0xF1) { out.ops.push_back({ op::XOR, imm }); ip += 7; continue; }
				if (p[2] == 0xC1) { out.ops.push_back({ op::ADD, imm }); ip += 7; continue; }
				if (p[2] == 0xE9) { out.ops.push_back({ op::SUB, imm }); ip += 7; continue; }
			}
			// ROL/ROR RCX, imm8
			if (p[0] == 0x48 && p[1] == 0xC1)
			{
				if (p[2] == 0xC1) { out.ops.push_back({ op::ROL64, p[3] }); ip += 4; continue; }
				if (p[2] == 0xC9) { out.ops.push_back({ op::ROR64, p[3] }); ip += 4; continue; }
			}
			// ROL/ROR CL, imm8
			if (p[0] == 0xC0)
			{
				if (p[1] == 0xC1) { out.ops.push_back({ op::ROL8, p[2] }); ip += 3; continue; }
				if (p[1] == 0xC9) { out.ops.push_back({ op::ROR8, p[2] }); ip += 3; continue; }
			}
			// MOV RAX, RCX / MOV RAX, RDX / MOV RDX, RCX
			// (RAX is only modelled as the LEA result, so MOV RAX, RCX falls
			//  back to 0; no current block does that before a SUB RCX, RAX)
			if (p[0] == 0x48 && p[1] == 0x8B && (p[2] == 0xC1 || p[2] == 0xC2)) { if (p[2] == 0xC1) rax = 0; ip += 3; continue; }
			if (p[0] == 0x48 && p[1] == 0x8B && p[2] == 0xD1) { ip += 3; continue; }
			// MOV RAX, <imm64>
			if (p[0] == 0x48 && p[1] == 0xB8) { memcpy(&rax, p + 2, 8); ip += 10; continue; }
			// NOPs / stack frame noise
			if (p[0] == 0x90 || p[0] == 0xCC) { ip += 1; continue; }
			if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC) { ip += 4; continue; }
			if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xC4) { ip += 4; continue; }

			// CMP ECX, imm32  -> dispatch
			if (p[0] == 0x81 && p[1] == 0xF9)
			{
				const uint32_t imm = u32(ip + 2);
				intptr_t after = ip + 6;
				if (code[after] == 0x75) { take_branch(after + 2, after + 2 + static_cast<int8_t>(code[after + 1]), imm == key); continue; }
				if (code[after] == 0x74) { take_branch(after + 2, after + 2 + static_cast<int8_t>(code[after + 1]), imm != key); continue; }
				if (code[after] == 0x0F && (code[after + 1] == 0x85 || code[after + 1] == 0x84))
				{
					const int32_t rel = s32(after + 2);
					const bool je = code[after + 1] == 0x84;
					take_branch(after + 6, after + 6 + rel, je ? (imm == key) : (imm != key));
					continue;
				}
				ip = after;
				continue;
			}
			// CMP ECX, imm8 -> dispatch
			if (p[0] == 0x83 && p[1] == 0xF9)
			{
				const uint8_t imm = p[2];
				intptr_t after = ip + 3;
				if (code[after] == 0x75) { take_branch(after + 2, after + 2 + static_cast<int8_t>(code[after + 1]), imm == key); continue; }
				if (code[after] == 0x74) { take_branch(after + 2, after + 2 + static_cast<int8_t>(code[after + 1]), imm != key); continue; }
				if (code[after] == 0x0F && (code[after + 1] == 0x85 || code[after + 1] == 0x84))
				{
					const int32_t rel = s32(after + 2);
					const bool je = code[after + 1] == 0x84;
					take_branch(after + 6, after + 6 + rel, je ? (imm == key) : (imm != key));
					continue;
				}
				ip = after;
				continue;
			}
			// JMP rel8 / rel32
			if (p[0] == 0xEB) { ip = ip + 2 + static_cast<int8_t>(p[1]); continue; }
			if (p[0] == 0xE9) { ip = ip + 5 + s32(ip + 1); continue; }

			// Unknown instruction
			return false;
		}
		return false;
	}

	struct key_cache_entry
	{
		bool tried = false;
		op_list list{};
	};

	inline std::unordered_map<uint32_t, key_cache_entry>& key_cache()
	{
		static std::unordered_map<uint32_t, key_cache_entry> cache;
		return cache;
	}

	// Returns the op list for a key. Prefers the live stub; falls back to the
	// transcribed default block for every key (the default key is the only
	// block that is known offline).
	inline const op_list& ops_for_key(uint64_t stub, uint32_t key)
	{
		auto& entry = key_cache()[key];
		if (entry.tried) return entry.list;
		entry.tried = true;

		if (extract_ops(stub, key, entry.list) && entry.list.valid)
			return entry.list;

		entry.list.ops.clear();
		entry.list.valid = true;
		entry.list.hardcoded = true;
		entry.list.ops.push_back({ op::XOR, 0x73C954EFULL });
		entry.list.ops.push_back({ op::ROL8, 5 });
		entry.list.ops.push_back({ op::XOR, 0x2859D8A9ULL });
		entry.list.ops.push_back({ op::ROL8, 6 });

		windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_WARNING, "PUBGCRYPT",
			"Stub walk failed for key 0x%X, using the hardcoded default block", key);
		return entry.list;
	}

	inline uint64_t decrypt_keyed(uint64_t stub, uint32_t key, uint64_t enc)
	{
		if (!stub) return 0;
		uint64_t v = enc;
		apply_ops(ops_for_key(stub, key), v);
		return v;
	}

	// ------------------------------------------------------------------
	// Local shellcode call (external equivalent of PUBGEE's
	// iwc::ipc_call(stub, key, enc)).
	//
	// WEC is read/write only, so the stub is executed in this process at the
	// game's own VA as fn(rcx = key, rdx = enc). Nothing is copied up front:
	// the stub branches far outside its own page (2026-12-13: a jump ~11 MB
	// away), so game pages are mirrored on demand. A vectored handler, armed
	// only while this thread is inside the stub, catches the fault on an
	// unmapped page, reads that page from the game, commits it here at the
	// same VA and resumes. RIP-relative LEAs and data reads therefore see the
	// same addresses they see in-game.
	//
	// If a page cannot be mirrored, the handler restores the context captured
	// right before the call (no unwinding through the stub's frames, which
	// have no unwind info here) and the caller falls back to the emulator.
	// ------------------------------------------------------------------
	struct local_stub_t
	{
		uint64_t fn = 0;          // stub entry, same VA as in the game
		uint64_t lo = 0, hi = 0;  // range the handler may mirror
		uint32_t pagesMapped = 0;
		bool ready = false;
		PVOID veh = nullptr;
		std::unordered_set<uint64_t> reservations{}; // 64 KB regions we reserved
	};
	inline local_stub_t g_local_stub{};

	inline constexpr uint32_t kMaxMirroredPages = 4096;
	inline thread_local bool t_in_stub = false;
	inline thread_local volatile bool t_stub_faulted = false;
	inline thread_local CONTEXT t_stub_ctx{};

	using xe_fn_t = uint64_t(__fastcall*)(uint64_t key, uint64_t enc);

	inline bool mirror_game_page(uint64_t addr, bool exec)
	{
		const uint64_t page = addr & ~0xFFFULL;
		if (page < g_local_stub.lo || page >= g_local_stub.hi) return false;
		if (g_local_stub.pagesMapped >= kMaxMirroredPages) return false;

		MEMORY_BASIC_INFORMATION mbi{};
		if (!VirtualQuery(reinterpret_cast<void*>(page), &mbi, sizeof(mbi))) return false;
		if (mbi.State == MEM_COMMIT) return false; // a real fault on memory we (or someone) own
		const uint64_t region = page & ~0xFFFFULL;
		if (mbi.State == MEM_FREE)
		{
			if (!VirtualAlloc(reinterpret_cast<void*>(region), 0x10000, MEM_RESERVE, PAGE_NOACCESS))
				return false;
			g_local_stub.reservations.insert(region);
		}
		else if (!g_local_stub.reservations.count(reinterpret_cast<uint64_t>(mbi.AllocationBase)))
		{
			return false; // reserved by something else in this process
		}

		alignas(16) uint8_t buf[0x1000];
		memset(buf, 0, sizeof(buf));
		Memory::read(reinterpret_cast<void*>(page), buf, sizeof(buf));
		if (exec)
		{
			bool any = false;
			for (const uint8_t b : buf) { if (b) { any = true; break; } }
			if (!any) return false; // unreadable in the game too
		}

		void* mem = VirtualAlloc(reinterpret_cast<void*>(page), 0x1000, MEM_COMMIT, PAGE_READWRITE);
		if (mem != reinterpret_cast<void*>(page)) return false;
		memcpy(mem, buf, sizeof(buf));
		DWORD old = 0;
		VirtualProtect(mem, 0x1000, PAGE_EXECUTE_READWRITE, &old);
		FlushInstructionCache(GetCurrentProcess(), mem, 0x1000);
		g_local_stub.pagesMapped++;
		return true;
	}

	inline LONG CALLBACK stub_veh(PEXCEPTION_POINTERS ep)
	{
		if (!t_in_stub) return EXCEPTION_CONTINUE_SEARCH;
		const auto* er = ep->ExceptionRecord;
		if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2
			&& mirror_game_page(er->ExceptionInformation[1], er->ExceptionInformation[0] == 8))
			return EXCEPTION_CONTINUE_EXECUTION;

		// Abort the call: resume right after RtlCaptureContext in
		// call_local_stub_guarded with the faulted flag set.
		t_in_stub = false;
		t_stub_faulted = true;
		CONTEXT* c = ep->ContextRecord;
		const CONTEXT& s = t_stub_ctx;
		c->Rip = s.Rip; c->Rsp = s.Rsp; c->Rbp = s.Rbp; c->Rbx = s.Rbx;
		c->Rsi = s.Rsi; c->Rdi = s.Rdi; c->R12 = s.R12; c->R13 = s.R13;
		c->R14 = s.R14; c->R15 = s.R15; c->EFlags = s.EFlags;
		c->Xmm6 = s.Xmm6;   c->Xmm7 = s.Xmm7;   c->Xmm8 = s.Xmm8;   c->Xmm9 = s.Xmm9;
		c->Xmm10 = s.Xmm10; c->Xmm11 = s.Xmm11; c->Xmm12 = s.Xmm12; c->Xmm13 = s.Xmm13;
		c->Xmm14 = s.Xmm14; c->Xmm15 = s.Xmm15;
		return EXCEPTION_CONTINUE_EXECUTION;
	}

	__declspec(noinline) inline bool call_local_stub_guarded(uint64_t fn, uint64_t key, uint64_t enc, uint64_t* out)
	{
		t_stub_faulted = false;
		RtlCaptureContext(&t_stub_ctx);
		if (t_stub_faulted)
		{
			t_in_stub = false;
			return false;
		}
		t_in_stub = true;
		const uint64_t r = reinterpret_cast<xe_fn_t>(fn)(key, enc);
		t_in_stub = false;
		*out = r;
		return true;
	}

	// Game image size from its PE header; a generous default if the header
	// is unreadable or scrubbed.
	inline uint64_t game_image_size(uint64_t base)
	{
		constexpr uint64_t kDefault = 0x20000000;
		if (!base) return kDefault;
		const auto lfanew = Memory::read<uint32_t>(base + 0x3C);
		if (!lfanew || lfanew > 0x1000) return kDefault;
		const auto size = Memory::read<uint32_t>(base + lfanew + 0x50);
		if (size < 0x100000 || size > 0x40000000) return kDefault;
		return size;
	}

	inline bool map_local_stub(uint64_t stub)
	{
		if (g_local_stub.ready && g_local_stub.fn == stub) return true;
		if (!stub || stub < 0x10000) return false;

		MEMORY_BASIC_INFORMATION mbi{};
		if (!VirtualQuery(reinterpret_cast<void*>(stub), &mbi, sizeof(mbi)) || mbi.State != MEM_FREE)
		{
			windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_WARNING, "PUBGCRYPT",
				"Stub VA 0x%p is already in use in this process; cannot mirror it.", reinterpret_cast<void*>(stub));
			return false;
		}

		// Mirrorable range: the game image plus +-64 MB around the stub (the
		// stub may live in an AC allocation outside the image).
		const uint64_t base = Memory::getBaseAddress();
		const uint64_t imgEnd = base + game_image_size(base);
		constexpr uint64_t kAround = 0x4000000;
		const uint64_t sLo = stub > kAround ? stub - kAround : 0x10000;
		const uint64_t sHi = stub + kAround;
		g_local_stub.lo = base ? (std::min)(base, sLo) : sLo;
		g_local_stub.hi = (std::max)(imgEnd, sHi);

		if (!g_local_stub.veh)
			g_local_stub.veh = AddVectoredExceptionHandler(1, stub_veh);
		if (!g_local_stub.veh) return false;

		g_local_stub.fn = stub;
		g_local_stub.ready = true;
		windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_INFO, "PUBGCRYPT",
			"Xenuine stub will run in-process at its game VA 0x%p (mirror range 0x%llX-0x%llX)",
			reinterpret_cast<void*>(stub), g_local_stub.lo, g_local_stub.hi);
		return true;
	}

	// Returns false if the local stub is not ready or the call faulted.
	inline bool call_local_stub(uint32_t key, uint64_t enc, uint64_t& out)
	{
		if (!g_local_stub.ready) return false;
		return call_local_stub_guarded(g_local_stub.fn, key, enc, &out);
	}
	// Per-key pointer decrypt with heap validation. Tries the walked block
	// first, then the transcribed default block (the walk is unverified), then
	// the raw value.
	inline uint64_t decrypt_ptr_keyed(uint64_t stub, uint32_t key, uint64_t raw)
	{
		if (!raw) return 0;

		// Same as PUBGEE PtrWithKey: decrypt first, raw only as the fallback.
		uint64_t called = 0;
		if (call_local_stub(key, raw, called) && is_heap_object(called))
			return called;
		if (!stub) return is_heap_object(raw) ? raw : 0;

		const op_list& walked = ops_for_key(stub, key);
		uint64_t v = raw;
		apply_ops(walked, v);
		if (is_heap_object(v)) return v;

		if (!walked.hardcoded)
		{
			static const op_list fallback = []
			{
				op_list l;
				l.valid = true;
				l.hardcoded = true;
				l.ops.push_back({ op::XOR, 0x73C954EFULL });
				l.ops.push_back({ op::ROL8, 5 });
				l.ops.push_back({ op::XOR, 0x2859D8A9ULL });
				l.ops.push_back({ op::ROL8, 6 });
				return l;
			}();
			v = raw;
			apply_ops(fallback, v);
			if (is_heap_object(v)) return v;
		}
		return is_heap_object(raw) ? raw : 0;
	}

	// Cached stub address, resolved once by EngineCore.
	inline uint64_t g_decrypt_stub = 0;

	// Locates the decrypt stub from OFFSET_XENUINE_DECRYPT (base + RVA).
	inline uint64_t read_decrypt_stub(uint64_t offsetAddress)
	{
		if (!offsetAddress) return 0;
		const uint64_t stub = Memory::read<uint64_t>(offsetAddress);
		return stub;
	}
}
