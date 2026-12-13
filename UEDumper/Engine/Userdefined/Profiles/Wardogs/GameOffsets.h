#pragma once

/************************************************************************************************
*	GameOffsets.h - Wardogs profile
*
*	setOffsets() for one game. Included by the shared Engine/Userdefined/Offsets.h after the
*	Offset / OffsetFlags definitions; see the examples there for flags and signatures.
************************************************************************************************/

inline std::vector<Offset> setOffsets()
{
	std::vector<Offset> offsets;

	// latest_dogs.exe ForcePages dump, 2026-12-10 (image 0x7FF75C550000, SizeOfImage 0xE2A4000).
	// Source: F:\repos\wdogs\CFramework\game\Cheat\Offsets.h (GNAMES/GOBJECTS/GWORLD constants).
	// None of these are encrypted. Not yet run through UEDumper.
	//
	// GNames: the FNamePool itself (Blocks at +0x10), no deref.
	offsets.push_back({ OFFSET_ADDRESS | OFFSET_DS, "OFFSET_GNAMES", 0xD17CD40 });
	// GObjects: UEDumper reads FChunkedFixedUObjectArray here, which is GUObjectArray (0xD24F550)
	// + 0x10 -> Objects @+0x00, NumElements @+0x14 (= GUObjectArray+0x24).
	offsets.push_back({ OFFSET_ADDRESS | OFFSET_DS, "OFFSET_GOBJECTS", 0xD24F560 });
	// GWorld: plain UWorld*.
	offsets.push_back({ OFFSET_ADDRESS | OFFSET_DS | OFFSET_LIVE_EDITOR, "OFFSET_GWORLD", 0xD3DBD08 });
	// GEngine: plain UEngine*.
	offsets.push_back({ OFFSET_ADDRESS | OFFSET_DS | OFFSET_LIVE_EDITOR, "OFFSET_GENGINE", 0xD3DEFC0 });

	return offsets;
}