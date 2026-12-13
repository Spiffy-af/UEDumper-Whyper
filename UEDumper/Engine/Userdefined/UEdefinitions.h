#pragma once
#include <minwindef.h>

/************************************************************************************************
*							Game-specific settings are in Profiles/<Game>/GameDefinitions.h
*
*	This file contains engine definitions you have to edit depending on the game.
*	If you are unfamiliar with the names, ask for help or try it out.
*	You will have to recompile the program if you make changes.
*	This is very important for the struct sizes, they change depending of your settings.
*	Every setting has its own Unreal engine comment and use the same naming as the UE
*	definitions so you can easily look them up.
*
*
************************************************************************************************/

//Dumper versions. Do not change this!
#define RELEASE_1_1_BETA	0
#define RELEASE_1_1_FINAL	1
#define RELEASE_1_2_BETA	2
#define RELEASE_1_2_FINAL	3
#define RELEASE_1_3_BETA	4
#define RELEASE_1_3_FINAL	5
#define RELEASE_1_4_BETA	6
#define RELEASE_1_4_FINAL	7
#define RELEASE_1_5_BETA	8
#define RELEASE_1_5_FINAL	9
#define RELEASE_1_6_BETA	10
#define RELEASE_1_6_FINAL	11
#define RELEASE_1_7_BETA	12
#define RELEASE_1_7_FINAL	13
#define RELEASE_1_8_BETA	14
#define RELEASE_1_8_FINAL	15
#define RELEASE_1_9_BETA	16
#define RELEASE_1_9_FINAL	17
#define RELEASE_1_10_BETA	18
#define RELEASE_1_10_FINAL	19
#define RELEASE_1_11_BETA	20
#define RELEASE_1_11_FINAL	21

#define DUMPER_VERSION RELEASE_1_11_FINAL


/// This file contains engine definitions that you have to edit depending on the game!
///	These values have to be set and the program has to recompile to set set the settings



//supported unreal engine versions, dont edit
#define UE_NOT_SET  99
#define UE_4_19		0
#define UE_4_20		1
#define UE_4_21		2
#define UE_4_22		3
#define UE_4_23		4
#define UE_4_24		5
#define UE_4_25		6
#define UE_4_26		7
#define UE_4_27		8
#define UE_5_00		9
#define UE_5_01		10
#define UE_5_02		11
#define UE_5_03		12
#define UE_5_04   13
#define UE_5_05   14
#define UE_5_06   15
#define UE_5_07		16 // Fixes FFieldClass::Id offset

/************************************************************************************************
*	Game profile
*
*	Everything game-specific (UE_VERSION, the PUBG switch, FName/GObjects settings, ...) lives in
*	Engine/Userdefined/Profiles/<Game>/GameDefinitions.h. The build configuration picks the
*	profile: Debug-PUBG / Release-PUBG build Profiles/PUBG, plain Debug / Release build
*	Profiles/Default. See Profiles/README.md to add a game.
************************************************************************************************/
#include <GameDefinitions.h>

/* FName pool entry layout (UE >= 4.23, WITH_CASE_PRESERVING_NAME FALSE).
 * Stock UE: entries are 2-byte aligned, the 16-bit header is the first field and the characters
 * follow it. Profiles override these when a game inserts fields into FNameEntry (see Wardogs). */
#ifndef FNAME_ENTRY_STRIDE
#define FNAME_ENTRY_STRIDE 2
#endif
#ifndef FNAME_ENTRY_HEADER_OFFSET
#define FNAME_ENTRY_HEADER_OFFSET 0
#endif
#ifndef FNAME_ENTRY_CHARS_OFFSET
#define FNAME_ENTRY_CHARS_OFFSET (FNAME_ENTRY_HEADER_OFFSET + 2)
#endif
// Optional: if the byte at entry + FNAME_ENTRY_FIXED_LEN_MARKER_OFFSET equals
// FNAME_ENTRY_FIXED_LEN_MARKER_VALUE, the name is FNAME_ENTRY_FIXED_LEN characters long
// regardless of the header. Leave undefined for stock UE.
