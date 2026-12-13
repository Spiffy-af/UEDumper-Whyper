#pragma once

#include <windows.h>
#include <dbghelp.h>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

namespace wec {

// ---------------------------------------------------------------------------
// Dynamically loads dbghelp.dll from the Windows SDK Debuggers directory
// (same version WinDbg uses) which has full PDB type stream support.
// Falls back to the system dbghelp.dll if the SDK version isn't found.
// ---------------------------------------------------------------------------
class pdb_resolver {
	HANDLE  proc_{};
	DWORD64 mod_base_{};
	uint64_t real_base_{};
	bool    initialized_{};
	bool    loaded_{};
	HMODULE hDbgHelp_{};

	// Function pointers — resolved from the loaded dbghelp.dll
	decltype(&::SymSetOptions)          pSymSetOptions{};
	decltype(&::SymGetOptions)          pSymGetOptions{};
	decltype(&::SymInitializeW)         pSymInitializeW{};
	decltype(&::SymCleanup)             pSymCleanup{};
	decltype(&::SymLoadModuleExW)       pSymLoadModuleExW{};
	decltype(&::SymUnloadModule64)      pSymUnloadModule64{};
	decltype(&::SymFromName)            pSymFromName{};
	decltype(&::SymFromAddr)            pSymFromAddr{};
	decltype(&::SymGetTypeFromName)     pSymGetTypeFromName{};
	decltype(&::SymGetTypeInfo)         pSymGetTypeInfo{};

	bool load_dbghelp() {
		// Try the WinDbg/SDK version first — it has full type support
		static const wchar_t* paths[] = {
			L"C:\\Program Files (x86)\\Windows Kits\\10\\Debuggers\\x64\\dbghelp.dll",
			L"C:\\Program Files\\Windows Kits\\10\\Debuggers\\x64\\dbghelp.dll",
			L"dbghelp.dll" // system fallback
		};
		for (auto* path : paths) {
			hDbgHelp_ = LoadLibraryW(path);
			if (hDbgHelp_) break;
		}
		if (!hDbgHelp_) return false;

		#define LOAD(fn) p##fn = (decltype(&::fn))GetProcAddress(hDbgHelp_, #fn); if (!p##fn) return false
		LOAD(SymSetOptions);
		LOAD(SymGetOptions);
		LOAD(SymInitializeW);
		LOAD(SymCleanup);
		LOAD(SymLoadModuleExW);
		LOAD(SymUnloadModule64);
		LOAD(SymFromName);
		LOAD(SymFromAddr);
		LOAD(SymGetTypeFromName);
		LOAD(SymGetTypeInfo);
		#undef LOAD
		return true;
	}

public:
	pdb_resolver() {
		if (!load_dbghelp()) return;
		proc_ = GetCurrentProcess();
		pSymSetOptions(pSymGetOptions() | SYMOPT_UNDNAME | SYMOPT_DEBUG);
		if (pSymInitializeW(proc_, L"srv*C:\\Symbols*https://msdl.microsoft.com/download/symbols", FALSE))
			initialized_ = true;
	}

	~pdb_resolver() { unload(); }

	bool load(const wchar_t* module_path, uint64_t base) {
		if (!initialized_) return false;
		if (loaded_) unload();

		DWORD img_size = 0;
		HMODULE hm = LoadLibraryExW(module_path, NULL, DONT_RESOLVE_DLL_REFERENCES);
		if (hm) {
			auto* dos = (IMAGE_DOS_HEADER*)hm;
			auto* nt  = (IMAGE_NT_HEADERS*)((uint8_t*)dos + dos->e_lfanew);
			img_size  = nt->OptionalHeader.SizeOfImage;
			FreeLibrary(hm);
		}

		constexpr DWORD64 DUMMY_BASE = 0x10000000;
		mod_base_ = pSymLoadModuleExW(proc_, NULL, module_path, NULL,
			DUMMY_BASE, img_size, NULL, 0);
		if (!mod_base_) {
			mod_base_ = pSymLoadModuleExW(proc_, NULL, module_path, NULL,
				(DWORD64)base, img_size, NULL, 0);
		}
		if (!mod_base_) return false;

		real_base_ = base;
		loaded_ = true;
		return true;
	}

	uint64_t resolve(const char* name) {
		if (!loaded_) return 0;

		alignas(SYMBOL_INFO) char buf[sizeof(SYMBOL_INFO) + MAX_SYM_NAME]{};
		auto* info   = (SYMBOL_INFO*)buf;
		info->SizeOfStruct = sizeof(SYMBOL_INFO);
		info->MaxNameLen   = MAX_SYM_NAME;

		if (!pSymFromName(proc_, name, info)) return 0;
		return real_base_ + ((uint64_t)info->Address - mod_base_);
	}

	struct address_symbol {
		std::string name;
		uint64_t address{};
		uint64_t displacement{};
		bool found{};
	};

	address_symbol symbol_from_address(uint64_t address) {
		address_symbol result{};
		if (!loaded_ || address < real_base_) return result;

		alignas(SYMBOL_INFO) char buf[sizeof(SYMBOL_INFO) + MAX_SYM_NAME]{};
		auto* info = reinterpret_cast<SYMBOL_INFO*>(buf);
		info->SizeOfStruct = sizeof(SYMBOL_INFO);
		info->MaxNameLen = MAX_SYM_NAME;
		const DWORD64 query = mod_base_ + (address - real_base_);
		DWORD64 displacement = 0;
		if (!pSymFromAddr(proc_, query, &displacement, info)) return result;
		result.name.assign(info->Name, info->NameLen);
		result.address = real_base_ + (info->Address - mod_base_);
		result.displacement = displacement;
		result.found = true;
		return result;
	}

	void unload() {
		if (loaded_ && pSymUnloadModule64) {
			pSymUnloadModule64(proc_, mod_base_);
			loaded_    = false;
			mod_base_  = 0;
		}
		if (initialized_ && pSymCleanup) {
			pSymCleanup(proc_);
			initialized_ = false;
		}
	}

	bool is_loaded() const { return loaded_; }

	// ── Type introspection ──

	struct field_info {
		uint32_t offset;
		uint32_t bit_offset;
		uint32_t bit_length;
		uint32_t size;
		bool     found;
	};

	struct offset_field_info {
		std::string path;
		uint32_t offset{};
		uint32_t size{};
		uint32_t relative_offset{};
		bool found{};
	};

	offset_field_info get_field_at_offset(const char* type_name,
									 uint32_t wanted_offset) {
		offset_field_info result{};
		if (!loaded_ || !type_name) return result;

		alignas(SYMBOL_INFO) char sym_buf[sizeof(SYMBOL_INFO) + MAX_SYM_NAME]{};
		auto* sym = reinterpret_cast<SYMBOL_INFO*>(sym_buf);
		sym->SizeOfStruct = sizeof(SYMBOL_INFO);
		sym->MaxNameLen = MAX_SYM_NAME;
		if (!pSymGetTypeFromName(proc_, mod_base_, type_name, sym))
			return result;

		std::function<bool(ULONG, uint32_t, const std::string&, unsigned)> walk;
		walk = [&](ULONG type, uint32_t base, const std::string& prefix,
				   unsigned depth) -> bool {
			if (depth > 12) return false;
			DWORD count = 0;
			if (!pSymGetTypeInfo(proc_, mod_base_, type,
					TI_GET_CHILDRENCOUNT, &count) || !count || count > 65536)
				return false;

			const size_t bytes = sizeof(TI_FINDCHILDREN_PARAMS) +
				(count > 1 ? (count - 1) * sizeof(ULONG) : 0);
			std::vector<uint8_t> storage(bytes);
			auto* children = reinterpret_cast<TI_FINDCHILDREN_PARAMS*>(storage.data());
			children->Count = count;
			children->Start = 0;
			if (!pSymGetTypeInfo(proc_, mod_base_, type,
					TI_FINDCHILDREN, children))
				return false;

			for (DWORD i = 0; i < count; ++i) {
				const ULONG child = children->ChildId[i];
				DWORD member_offset = 0;
				if (!pSymGetTypeInfo(proc_, mod_base_, child,
						TI_GET_OFFSET, &member_offset))
					continue;
				ULONG child_type = 0;
				pSymGetTypeInfo(proc_, mod_base_, child,
					TI_GET_TYPE, &child_type);
				ULONG64 length = 0;
				if (child_type)
					pSymGetTypeInfo(proc_, mod_base_, child_type,
						TI_GET_LENGTH, &length);
				if (!length)
					pSymGetTypeInfo(proc_, mod_base_, child,
						TI_GET_LENGTH, &length);
				if (!length) length = 1;

				const uint64_t absolute =
					static_cast<uint64_t>(base) + member_offset;
				if (wanted_offset < absolute ||
					static_cast<uint64_t>(wanted_offset) >= absolute + length)
					continue;

				WCHAR* wide_name = nullptr;
				std::string name = "<anonymous>";
				if (pSymGetTypeInfo(proc_, mod_base_, child,
						TI_GET_SYMNAME, &wide_name) && wide_name) {
					char narrow[512]{};
					WideCharToMultiByte(CP_UTF8, 0, wide_name, -1,
						narrow, sizeof(narrow), nullptr, nullptr);
					LocalFree(wide_name);
					name = narrow;
				}
				const std::string path = prefix.empty()
					? name : prefix + "." + name;

				/* DIA SymTagEnum::SymTagUDT. Avoid a dependency on cvconst.h,
				 * which is absent from some standalone Windows SDK installs. */
				constexpr DWORD kSymTagUdt = 11;
				DWORD tag = 0;
				if (child_type)
					pSymGetTypeInfo(proc_, mod_base_, child_type,
						TI_GET_SYMTAG, &tag);
				if (child_type && tag == kSymTagUdt &&
					walk(child_type, static_cast<uint32_t>(absolute),
						 path, depth + 1))
					return true;

				result.path = path;
				result.offset = static_cast<uint32_t>(absolute);
				result.size = static_cast<uint32_t>(
					length > UINT32_MAX ? UINT32_MAX : length);
				result.relative_offset = wanted_offset - result.offset;
				result.found = true;
				return true;
			}
			return false;
		};

		walk(sym->TypeIndex, 0, type_name, 0);
		return result;
	}

	uint32_t get_type_size(const char* type_name) {
		if (!loaded_) return 0;

		alignas(SYMBOL_INFO) char buf[sizeof(SYMBOL_INFO) + MAX_SYM_NAME]{};
		auto* info = (SYMBOL_INFO*)buf;
		info->SizeOfStruct = sizeof(SYMBOL_INFO);
		info->MaxNameLen   = MAX_SYM_NAME;

		if (!pSymGetTypeFromName(proc_, mod_base_, type_name, info))
			return 0;

		ULONG64 length = 0;
		if (!pSymGetTypeInfo(proc_, mod_base_, info->TypeIndex, TI_GET_LENGTH, &length))
			return 0;

		return (uint32_t)length;
	}

	field_info get_field_info(const char* type_name, const char* field_path) {
		if (!loaded_) return {0, 0, 0, 0, false};

		alignas(SYMBOL_INFO) char sym_buf[sizeof(SYMBOL_INFO) + MAX_SYM_NAME]{};
		auto* sym = (SYMBOL_INFO*)sym_buf;
		sym->SizeOfStruct = sizeof(SYMBOL_INFO);
		sym->MaxNameLen   = MAX_SYM_NAME;

		if (!pSymGetTypeFromName(proc_, mod_base_, type_name, sym))
			return {0, 0, 0, 0, false};

		char path[512];
		strncpy_s(path, field_path, _TRUNCATE);

		const char* segments[32];
		int seg_count = 0;
		char* tok_ctx = nullptr;
		for (char* s = strtok_s(path, ".", &tok_ctx); s && seg_count < 32;
			 s = strtok_s(nullptr, ".", &tok_ctx))
			segments[seg_count++] = s;

		if (seg_count == 0) return {0, 0, 0, 0, false};

		ULONG cur_type = sym->TypeIndex;
		uint32_t accum_offset = 0;

		for (int si = 0; si < seg_count; si++) {
			bool is_last = (si == seg_count - 1);

			DWORD child_count = 0;
			if (!pSymGetTypeInfo(proc_, mod_base_, cur_type,
					TI_GET_CHILDRENCOUNT, &child_count) || child_count == 0)
				return {0, 0, 0, 0, false};

			auto fc_size = sizeof(TI_FINDCHILDREN_PARAMS)
				+ (child_count > 1 ? child_count - 1 : 0) * sizeof(ULONG);
			auto* fc = (TI_FINDCHILDREN_PARAMS*)_alloca(fc_size);
			memset(fc, 0, fc_size);
			fc->Count = child_count;

			if (!pSymGetTypeInfo(proc_, mod_base_, cur_type, TI_FINDCHILDREN, fc))
				return {0, 0, 0, 0, false};

			bool found = false;
			for (DWORD i = 0; i < child_count; i++) {
				WCHAR* name_w = nullptr;
				if (!pSymGetTypeInfo(proc_, mod_base_, fc->ChildId[i],
						TI_GET_SYMNAME, &name_w))
					continue;

				char name[256];
				WideCharToMultiByte(CP_ACP, 0, name_w, -1,
					name, sizeof(name), NULL, NULL);
				LocalFree(name_w);

				if (strcmp(name, segments[si]) != 0) continue;
				found = true;

				DWORD off = 0;
				pSymGetTypeInfo(proc_, mod_base_, fc->ChildId[i],
					TI_GET_OFFSET, &off);
				accum_offset += off;

				if (is_last) {
					field_info fi{};
					fi.offset = accum_offset;
					fi.found  = true;

					DWORD bit_pos = 0;
					if (pSymGetTypeInfo(proc_, mod_base_, fc->ChildId[i],
							TI_GET_BITPOSITION, &bit_pos)) {
						fi.bit_offset = bit_pos;
						ULONG64 bit_len = 0;
						pSymGetTypeInfo(proc_, mod_base_, fc->ChildId[i],
							TI_GET_LENGTH, &bit_len);
						fi.bit_length = (uint32_t)bit_len;
					}

					ULONG child_type = 0;
					if (pSymGetTypeInfo(proc_, mod_base_, fc->ChildId[i],
							TI_GET_TYPE, &child_type)) {
						ULONG64 len = 0;
						pSymGetTypeInfo(proc_, mod_base_, child_type,
							TI_GET_LENGTH, &len);
						fi.size = (uint32_t)len;
					}

					return fi;
				}

				ULONG child_type = 0;
				if (!pSymGetTypeInfo(proc_, mod_base_, fc->ChildId[i],
						TI_GET_TYPE, &child_type))
					return {0, 0, 0, 0, false};
				cur_type = child_type;
				break;
			}

			if (!found) return {0, 0, 0, 0, false};
		}

		return {0, 0, 0, 0, false};
	}
};

} // namespace wec
