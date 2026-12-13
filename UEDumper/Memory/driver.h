// ReSharper disable CppNonInlineFunctionDefinitionInHeaderFile
#pragma once

//add any other includes here your driver might use
#include <Windows.h>
#include <tlhelp32.h>

#include <cstdint>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <vector>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <io.h>
#include <system_error>

#include "Frontend/Windows/LogWindow.h"

#ifdef _WIN64
// WEC is a x64-only, header-only kernel R/W primitive. It performs its own
// elevation + silo setup in WEC::setup(); afterwards bitmap_rpm/bitmap_wpm give
// CR3-qualified process reads/writes that do not rely on a process handle.
#include "WEC/WEC.hpp"
#endif

/*
██████╗░██╗░░░░░███████╗░█████╗░░██████╗███████╗  ██████╗░███████╗░█████╗░██████╗░██╗
██╔══██╗██║░░░░░██╔════╝██╔══██╗██╔════╝██╔════╝  ██╔══██╗██╔════╝██╔══██╗██╔══██╗██║
██████╔╝██║░░░░░█████╗░░███████║╚█████╗░█████╗░░  ██████╔╝█████╗░░███████║██║░░██║██║
██╔═══╝░██║░░░░░██╔══╝░░██╔══██║░╚═══██╗██╔══╝░░  ██╔══██╗██╔══╝░░██╔══██║██║░░██║╚═╝
██║░░░░░███████╗███████╗██║░░██║██████╔╝███████╗  ██║░░██║███████╗██║░░██║██████╔╝██╗
╚═╝░░░░░╚══════╝╚══════╝╚═╝░░╚═╝╚═════╝░╚══════╝  ╚═╝░░╚═╝╚══════╝╚═╝░░╚═╝╚═════╝░╚═╝
*/


/// here should be your driver functions
///	DO NOT call any of those functions from any class,
///	they should only get called from the memory class (memory.cpp and memory.h)
/// DO NOT include this file in any other file, you might get linker errors!
/// ANY CHANGES you do to the params in functions, make sure you also edit the memory.cpp and memory.h file!

//global variables here
HANDLE procHandle = nullptr;

#ifdef _WIN64
namespace wec_bridge
{
	// The exploit is process-global and lives for the whole dumper session. The
	// BitmapSentinel backend installed by setup() is a single global slot, so a
	// single instance is expected.
	inline std::unique_ptr<wec::WEC> engine{};
	// Serializes bridge/backend use: BitmapSentinel's translation cache is not
	// internally locked and reads come from several dump/editor threads.
	inline std::mutex gate{};
	inline uint64_t targetCr3 = 0;
	inline int targetPid = 0;
	inline bool ready = false;
	inline std::string failure{};

	inline bool usable()
	{
		return ready && engine != nullptr;
	}

	inline void set_target(const int pid)
	{
		std::lock_guard<std::mutex> lock(gate);
		targetPid = pid;
		targetCr3 = 0;

		if (!usable() || pid <= 0)
			return;

		// EPROCESS can briefly race a freshly-spawned process; keep this short.
		for (int attempt = 0; attempt < 20 && targetCr3 == 0; ++attempt)
		{
			targetCr3 = engine->bitmap_process_dtb(static_cast<uint32_t>(pid)) & 0x000FFFFFFFFFF000ull;
			if (targetCr3 == 0)
				SwitchToThread();
		}

		if (targetCr3 != 0)
		{
			windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_INFO, "WEC",
				"Target PID %d -> CR3 0x%llX", pid,
				static_cast<unsigned long long>(targetCr3));
		}
		else
		{
			windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_ERROR, "WEC",
				"Could not resolve CR3 for PID %d, falling back to ReadProcessMemory/WriteProcessMemory", pid);
			printf("[WEC] could not resolve CR3 for PID %d\n", pid);
			fflush(stdout);
		}
	}


	inline size_t read(const void* address, void* buffer, const size_t size)
	{
		std::lock_guard<std::mutex> lock(gate);
		if (!usable() || targetCr3 == 0 || size == 0)
			return 0;

		// Walk page-aligned chunks and keep going past individual faults so one
		// non-resident page cannot truncate a large read (e.g. the .text scan).
		// `done` only tracks the leading contiguous run; _read falls back to RPM
		// for the remainder, and already-filled later bytes stay valid.
		auto* out = static_cast<uint8_t*>(buffer);
		const uintptr_t base = reinterpret_cast<uintptr_t>(address);
		size_t done = 0;
		bool gap = false;
		for (size_t off = 0; off < size;)
		{
			const size_t room = 0x1000 - ((base + off) & 0xFFF);
			const size_t chunk = size - off < room ? size - off : room;
			const size_t got = engine->bitmap_rpm(base + off, out + off, chunk, targetCr3);
			if (got < chunk)
			{
				memset(out + off + got, 0, chunk - got);
				gap = true;
			}
			if (!gap)
				done = off + got;
			off += chunk;
		}
		return done;
	}

	inline size_t write(void* address, const void* buffer, const size_t size)
	{
		std::lock_guard<std::mutex> lock(gate);
		if (!usable() || targetCr3 == 0 || size == 0)
			return 0;

		const auto* in = static_cast<const uint8_t*>(buffer);
		const uintptr_t base = reinterpret_cast<uintptr_t>(address);
		size_t done = 0;
		while (done < size)
		{
			const size_t put = engine->bitmap_wpm(base + done, in + done, size - done, targetCr3);
			if (put == 0)
				break;
			done += put;
		}
		return done;
	}

	// Redirects the CRT stdout of WEC::setup() into a temp file and replays it
	// through the log window. WEC reports the ksecdd lookaside restore and other
	// setup diagnostics with printf, which otherwise only reach the console.
	class stdout_capture
	{
	public:
		stdout_capture()
		{
			savedFd_ = _dup(_fileno(stdout));
			if (savedFd_ < 0)
				return;

			wchar_t dir[MAX_PATH]{};
			GetTempPathW(MAX_PATH, dir);
			path_ = std::filesystem::path(dir) /
				(L"uedumper_wec_" + std::to_wstring(GetCurrentProcessId()) + L".log");

			FILE* file = nullptr;
			if (freopen_s(&file, path_.string().c_str(), "w", stdout) != 0)
			{
				_close(savedFd_);
				savedFd_ = -1;
				path_.clear();
			}
		}

		~stdout_capture() { stop(); }

		void stop()
		{
			if (savedFd_ < 0)
				return;
			fflush(stdout);
			_dup2(savedFd_, _fileno(stdout));
			_close(savedFd_);
			savedFd_ = -1;
		}

		void forward()
		{
			if (path_.empty())
				return;

			std::ifstream file(path_);
			std::string line;
			while (std::getline(file, line))
			{
				if (line.empty())
					continue;
				const auto level = line.rfind("[!]", 0) == 0
					? windows::LogWindow::logLevels::LOGLEVEL_ERROR
					: windows::LogWindow::logLevels::LOGLEVEL_INFO;
				windows::LogWindow::Log(level, "WEC", "%s", line.c_str());
			}

			std::error_code ec;
			std::filesystem::remove(path_, ec);
		}

	private:
		int savedFd_ = -1;
		std::filesystem::path path_{};
	};

	inline uint64_t module_base(const int pid)
	{
		std::lock_guard<std::mutex> lock(gate);
		if (!usable() || pid <= 0)
			return 0;

		const auto modules = engine->bitmap_enum_process_modules(static_cast<uint32_t>(pid));
		return modules.empty() ? 0 : modules.front().base;
	}
}
#endif

//in case you need to initialize anything BEFORE your com works, you can do this in here.
//this function IS NOT DESIGNED to already take the process name as input or anything related to the target process
//use the function "load" below which will contain data about the process name
inline void init()
{
#ifdef _WIN64
	std::lock_guard<std::mutex> lock(wec_bridge::gate);
	if (wec_bridge::ready)
		return;

	printf("[WEC] initializing exploit backend...\n");
	fflush(stdout);
	windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_INFO, "WEC",
		"Initializing WEC exploit backend...");

	// Construction resolves the kernel gadgets/exports. It is kept separate from
	// setup() so a constructor failure can be reported before touching the silo.
	auto instance = std::unique_ptr<wec::WEC>(new (std::nothrow) wec::WEC());
	if (!instance)
	{
		wec_bridge::failure = "allocation failed";
		windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_ERROR, "WEC",
			"WEC allocation failed; falling back to ReadProcessMemory/WriteProcessMemory");
		return;
	}

	if (instance->get_last_error() != wec::wec_error::success)
	{
		wec_bridge::failure = instance->get_last_error_string();
		printf("[WEC] constructor failed: %s\n", wec_bridge::failure.c_str());
		fflush(stdout);
		windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_ERROR, "WEC",
			"WEC constructor failed: %s; falling back to ReadProcessMemory/WriteProcessMemory",
			wec_bridge::failure.c_str());
		return;
	}

	// Work between the constructor and setup() can drop the impersonation token;
	// the reference consumer re-impersonates for the same reason.
	if (!instance->re_impersonate_for_setup())
	{
		windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_WARNING, "WEC",
			"WEC re-impersonation failed, trying setup anyway (%s)", instance->get_last_error_string());
	}

	// setup() runs the silo dependency/ksecdd phases, patches the lookaside back
	// before returning, then installs the persistent bitmap backend. Its printf
	// diagnostics (including the ksec lookaside result) are replayed to the log.
	wec_bridge::stdout_capture capture;
	const bool setupOk = instance->setup();
	const bool initOk = setupOk && instance->is_initialized();
	const bool backendOk = initOk && instance->bitmap_backend_ready();
	capture.stop();
	capture.forward();

	if (!setupOk || !initOk || !backendOk)
	{
		wec_bridge::failure = instance->get_last_error_string();
		printf("[WEC] setup failed: %s\n", wec_bridge::failure.c_str());
		fflush(stdout);
		windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_ERROR, "WEC",
			"WEC setup failed: %s; falling back to ReadProcessMemory/WriteProcessMemory",
			wec_bridge::failure.c_str());
		return;
	}

	wec_bridge::engine = std::move(instance);
	wec_bridge::ready = true;

	printf("[WEC] ready (kernel base 0x%llX)\n",
		static_cast<unsigned long long>(wec_bridge::engine->kernel_base()));
	fflush(stdout);
	windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_INFO, "WEC",
		"WEC exploit ready; reads/writes now use the kernel bitmap backend (kernel base 0x%llX)",
		static_cast<unsigned long long>(wec_bridge::engine->kernel_base()));
	fflush(stdout);
#else
	// WEC is x64-only; the Win32 configurations keep the plain RPM/WPM path.
#endif
}

uint64_t _getBaseAddress(const wchar_t* processName, int& pid);

void attachToProcess(const int& pid);

/**
 * \brief use this function to initialize the target process
 * \param processName process name as input
 * \param baseAddress base address of the process gets returned
 * \param processID process id of the process gets returned
 */
inline void loadData(std::string& processName, uint64_t& baseAddress, int& processID)
{
    const auto name = std::wstring(processName.begin(), processName.end());

    baseAddress = _getBaseAddress(name.c_str(), processID);

    attachToProcess(processID);
}

/**
 * \brief read function (replace with your read logic)
 * \param address memory address to read from
 * \param buffer memory address to write to
 * \param size size of memory to read (expects the buffer/address to have this size too)
 */
inline void _read(const void* address, void* buffer, const DWORD64 size)
{
#ifdef _WIN64
	// Primary path: kernel-driven read against the target CR3, so a process
	// handle or anti-cheat handle restrictions are irrelevant.
	const size_t viaWec = wec_bridge::read(address, buffer, static_cast<size_t>(size));
	if (viaWec >= size)
		return;

	// Partial read: finish the tail with RPM if a handle is available.
	if (viaWec > 0)
	{
		size_t bytes_read = 0;
		ReadProcessMemory(procHandle,
			static_cast<const uint8_t*>(address) + viaWec,
			static_cast<uint8_t*>(buffer) + viaWec,
			static_cast<SIZE_T>(size - viaWec), &bytes_read);
		return;
	}
#endif

	size_t bytes_read = 0;
	BOOL b = ReadProcessMemory(procHandle, address, buffer, size, &bytes_read);
	//if failed, try with lower byte amount
	if (!b)
	{
		//always read 10 bytes lower
		for (int i = 1; i < size && !b; i += 10)
		{
			b = ReadProcessMemory(procHandle, address, buffer, size - i, nullptr);
		}
	}
}


/**
 * \brief write function (replace with your write logic)
 * \param address memory address to write to
 * \param buffer memory address to write from
 * \param size size of memory to write (expects the buffer/address to have this size too)
 */
inline void _write(void* address, const void* buffer, const DWORD64 size)
{
#ifdef _WIN64
	const size_t viaWec = wec_bridge::write(address, buffer, static_cast<size_t>(size));
	if (viaWec >= size)
		return;

	if (viaWec > 0)
	{
		WriteProcessMemory(procHandle,
			static_cast<uint8_t*>(address) + viaWec,
			static_cast<const uint8_t*>(buffer) + viaWec,
			static_cast<SIZE_T>(size - viaWec), nullptr);
		return;
	}
#endif

	WriteProcessMemory(procHandle, address, buffer, size, nullptr);
}


/**
 * \brief gets the process base address. If you adjust the params, make sure to change them in memory.cpp too
 * \param processName the name of the process
 * \param pid returns the process id
 * \return process base address
 */
uint64_t _getBaseAddress(const wchar_t* processName, int& pid)
{
    uint64_t baseAddress = 0;

    if (!pid)
    {
        // Get a handle to the process
        const HANDLE hProcess = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hProcess == INVALID_HANDLE_VALUE) {
            return false;
        }

        // Collect every process with the given filename. Some games run the same
        // exe twice: PUBG's TslGame.exe is a ~30 MB launcher stub that spawns the
        // real TslGame.exe as its child. The stub maps the same image but never
        // initializes the engine (GNames stays 0, the Xenuine slot keeps its
        // bootstrap), so prefer a match whose parent is also a match.
        PROCESSENTRY32 pe32 = { sizeof(PROCESSENTRY32) };
        if (!Process32First(hProcess, &pe32)) {
            CloseHandle(hProcess);
            return false;
        }
        std::vector<std::pair<DWORD, DWORD>> matches; // pid, parent pid
        do {
            if (wcscmp(pe32.szExeFile, processName) == 0)
                matches.emplace_back(pe32.th32ProcessID, pe32.th32ParentProcessID);
        } while (Process32Next(hProcess, &pe32));

        CloseHandle(hProcess);

        for (const auto& [candidate, parent] : matches) {
            for (const auto& other : matches) {
                if (other.first == parent) {
                    pid = static_cast<int>(candidate);
                    break;
                }
            }
            if (pid) break;
        }
        if (!pid && !matches.empty())
            pid = static_cast<int>(matches.front().first);
        if (matches.size() > 1)
            windows::LogWindow::Log(windows::LogWindow::logLevels::LOGLEVEL_INFO, "MEMORY",
                "%zu processes named %ls; picked PID %d", matches.size(), processName, pid);
    }

    // Get the base address of the process in memory
    if (pid != 0) {
        const HANDLE hModule = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (hModule != INVALID_HANDLE_VALUE) {
            MODULEENTRY32 me32 = { sizeof(MODULEENTRY32) };
            if (Module32First(hModule, &me32)) {
                baseAddress = reinterpret_cast<DWORD64>(me32.modBaseAddr);
            }
            CloseHandle(hModule);
        }
    }

    // Anti-cheats commonly strip module enumeration; the kernel backend can
    // still walk the target PEB module list when Toolhelp comes up empty.
    if (baseAddress == 0 && pid != 0) {
#ifdef _WIN64
        baseAddress = wec_bridge::module_base(pid);
#endif
    }

    // Clean up and return

    return baseAddress;
}

/**
 * \brief this function might not be needed for your driver, this just attaches to the process
 * \param pid process id of the target process
 */
void attachToProcess(const int& pid)
{
    procHandle = OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
#ifdef _WIN64
    // Resolve the target CR3 once; every subsequent read/write is qualified by it.
    wec_bridge::set_target(pid);
#endif
}
