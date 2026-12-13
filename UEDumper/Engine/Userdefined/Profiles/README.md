# Game profiles

Each folder here is one game. The build configuration picks the folder:

| Configuration | Profile folder |
|---|---|
| `Debug` / `Release` | `Default` (stock template, `0xDEADBEEF` offsets) |
| `Debug-PUBG` / `Release-PUBG` | `PUBG` |
| `Debug-Wardogs` / `Release-Wardogs` | `Wardogs` |

`UEDumper.vcxproj` derives `$(GameProfile)` from the text after the `-` in the configuration name
and adds `Engine\Userdefined\Profiles\$(GameProfile)` to the include path. The shared headers pull
the profile in with angle-bracket includes:

- `Engine/Userdefined/UEdefinitions.h` -> `<GameDefinitions.h>` (UE_VERSION, PUBG switch, FName /
  GObjects settings, FNAME_ENTRY_* overrides, ...)
- `Engine/Userdefined/Offsets.h` -> `<GameOffsets.h>` (`setOffsets()`)

Each configuration builds into its own `x64\<Configuration>\` folder, so switching games never mixes
object files.

## Adding a game

1. Copy `Default` to `Profiles/<Game>` and edit `GameDefinitions.h` and `GameOffsets.h`.
2. In `UEDumper.vcxproj`, add two `ProjectConfiguration` items, `Debug-<Game>|x64` and
   `Release-<Game>|x64`, next to the existing ones. Optionally add the two headers as `ClInclude`.
3. In `UEDumper.sln`, add `Debug-<Game>|x64` / `Release-<Game>|x64` under
   `SolutionConfigurationPlatforms` and the matching `ActiveCfg` / `Build.0` lines for the project.

Game-specific *code* (not just settings) goes behind a macro the profile defines, the way PUBG's
ciphers sit behind `#if PUBG`.