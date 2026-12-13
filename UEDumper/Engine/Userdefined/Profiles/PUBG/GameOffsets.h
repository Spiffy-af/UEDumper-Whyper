#pragma once

/************************************************************************************************
*	GameOffsets.h - PUBG profile
*
*	setOffsets() for one game. Included by the shared Engine/Userdefined/Offsets.h after the
*	Offset / OffsetFlags definitions; see the examples there for flags and signatures.
************************************************************************************************/

inline std::vector<Offset> setOffsets()
{
	std::vector<Offset> offsets;

	// pubg_latest.exe, 2026-12-09 build (IDA base 0x7FF6D87C0000, SizeOfImage 0x1DC54000).
	// Source: PUBGEE games/pubg/sdk/offsets.h + the 2612.1.1.51 offsets pack, both of
	// which match the fresh SDK dump. No forcepages dump was on disk on 2026-12-12, so
	// none of these were re-derived against a new image.
	//
	// Live 2026-12-13 (same build, PID-correct child process): XENUINE_DECRYPT, GNAMES,
	// GOBJECTS and GOBJECTS_COUNT drove a full dump. GWORLD is still unverified.
	offsets.push_back({ OFFSET_ADDRESS, "OFFSET_XENUINE_DECRYPT", 0x14395528 }); // qword slot -> key-dispatched decrypt stub
	offsets.push_back({ OFFSET_ADDRESS, "OFFSET_GNAMES", 0x161255B0 });          // encrypted TNameEntryArray* holder
	offsets.push_back({ OFFSET_ADDRESS, "OFFSET_GOBJECTS", 0x15E45A08 });        // encrypted flat FUObjectItem*
	offsets.push_back({ OFFSET_ADDRESS, "OFFSET_GOBJECTS_COUNT", 0x15E45A18 });  // int32 NumElements (items + 0x10)
	offsets.push_back({ OFFSET_ADDRESS | OFFSET_LIVE_EDITOR, "OFFSET_GWORLD", 0x15E83C58 }); // encrypted UWorld*

	return offsets;
}
