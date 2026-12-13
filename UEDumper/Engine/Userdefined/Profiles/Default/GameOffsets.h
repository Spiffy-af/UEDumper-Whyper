#pragma once

/************************************************************************************************
*	GameOffsets.h - Default (template) profile
*
*	setOffsets() for one game. Included by the shared Engine/Userdefined/Offsets.h after the
*	Offset / OffsetFlags definitions; see the examples there for flags and signatures.
************************************************************************************************/

inline std::vector<Offset> setOffsets()
{
	std::vector<Offset> offsets;

	offsets.push_back({ OFFSET_ADDRESS | OFFSET_DS, "OFFSET_GNAMES", 0xDEADBEEF });
	offsets.push_back({ OFFSET_ADDRESS | OFFSET_DS, "OFFSET_GOBJECTS", 0xDEADBEEF });
	offsets.push_back({ OFFSET_ADDRESS | OFFSET_DS | OFFSET_LIVE_EDITOR, "OFFSET_GWORLD", 0xDEADBEEF });

	return offsets;
}
