#pragma once

/************************************************************************************************
*	GameDefinitions.h - PUBG profile
*
*	Engine settings for one game. Selected by the build configuration (see Profiles/README.md);
*	the shared Engine/Userdefined/UEdefinitions.h includes this file after the UE_x_xx constants.
*	Build with Debug-PUBG / Release-PUBG.
************************************************************************************************/

/* UE version settings */

//set your games ue version
#define UE_VERSION UE_4_24


/* Game target */

// PUBG (pubg_latest.exe / TslGame). PUBG ships a modified 4.x-style reflection
// (UProperty + UStruct::Children), so this build is pinned to UE_4_24 semantics and
// every PUBG-specific layout is an explicit override behind PUBG.
// See HANDOFF_PUBG.md and Engine/Core/Pubg/pubg_crypt.h.
#define PUBG TRUE

/* SDK and MDK generation */
//if this is set to true, the SDK will contain static asserts to check whether the struct sizes and members actually match their offsets
#define WRITE_STATIC_ASSERT_TESTS TRUE


/* FName settings */


//in case the FNames are encrypted, it will use your decryption function in FName_decryption.h
#define USE_FNAME_ENCRYPTION FALSE

//set this to TRUE if your game uses WITH_CASE_PRESERVING_NAME (WITH_EDITORONLY_DATA)
//if GNames fail, try setting this to true
//default FALSE
#define WITH_CASE_PRESERVING_NAME FALSE

//set this to false if your generation always stops and says you have a invalid fname offset
//however all this does is check if the first item is /Scrupt/Core.UObject which should always be the case
//default TRUE
#define BREAK_IF_INVALID_NAME TRUE


#if UE_VERSION < UE_4_23
//in EngineCore::FNameToString theres a premade FNameEntry calculation. Though games sometimes have a offset on that calculation
//such as Fortnite (version 3.5). Make sure to find that offset and set it!
//default 0
#define GNAMES_POOL_OFFSET 0
#endif

//only exists for UE version 5.1 and above
#if UE_VERSION > UE_5_00
//UECOMMENT: Storing it in the name table may save memory overall but new number suffixes will cause the name table to grow like unique strings do
//default FALSE
#define UE_FNAME_OUTLINE_NUMBER FALSE
#endif


/* SETTING FOR 4.25 */
#if UE_VERSION == UE_4_25

#define USE_LOWERCASE_STRUCT FALSE

#endif


#if UE_VERSION >= UE_4_25

//some UE server application enable STATS, FUObjectItem size will extend to 32
#define STATS FALSE

// See FUOBJECTITEM_OBJECTPTR_OFFSET if 'UObject* FUObjectItem::Object' isn't at index 0x0.
#if !STATS
#define FUOBJECTITEM_SIZE 24
#else
#define FUOBJECTITEM_SIZE 32
#endif

#else	//UE_VERSION < UE_4_25
#define FUOBJECTITEM_SIZE 24

#endif


/* UFunction settings */

/** UECOMMENT: Enable fast calls for event thunks into an event graph that have no parameters  */
//set this to false if your function offsets are all 0 or some weird values
//default TRUE
#define UE_BLUEPRINT_EVENTGRAPH_FASTCALLS TRUE

//only exists for UE version 5.0 and above
#if UE_VERSION >= UE_5_00
//UECOMMENT: Make sure that live coding define is available. Normally this is supplied by UBT
//default FALSE but in case function offsets are 0 set this to true
#define WITH_LIVE_CODING FALSE
#endif


/* UStruct settings */

#if UE_VERSION >= UE_4_22
//UECOMMENT: stores an array of parents per struct and uses this to compare - faster than 1 and thread-safe but can have issues with BP reinstancing and hot reload
//default TRUE
#define USTRUCT_FAST_ISCHILDOF_IMPL TRUE
#endif

#if UE_VERSION >= UE_4_25
//set this to true if function types show everywhere None
//default false
#define WITH_EDITORONLY_DATA FALSE
#endif

// If your game uses XOR encrypted GObjects, add the XOR key here (e.g. 0x8375 for Back4Blood)
#define GOBJECTS_XOR_ECRYPTION_KEY 0x0

// Define this as 0x8 for example, if using GOBJECTS_XOR_ECRYPTION_KEY on Back4Blood
// This is used when a chunk using XOR encryption has a nullptr at the start and needs padding
#define CHUNK_PADDING 0x0

// Define this as 0x8 for example, if dumping LongVinter
// For this game 'UObject* FUObjectItem::Object' isn't at index 0x0.
#define FUOBJECTITEM_OBJECTPTR_OFFSET 0x0
