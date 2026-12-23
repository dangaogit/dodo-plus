# cmake-rs forwards a toolchain file, but not -DANDROID_ABI or -DANDROID_PLATFORM.
# Select the same native stubs as the Rust linker for this Cargo target.
set(ANDROID_ABI "$ENV{ANDROID_ABI}")
set(ANDROID_PLATFORM "$ENV{ANDROID_PLATFORM}")
include("$ENV{ANDROID_NDK_HOME}/build/cmake/platforms.cmake")
if(NDK_MAX_PLATFORM_LEVEL LESS 36)
    set(ANDROID_PLATFORM "android-${NDK_MAX_PLATFORM_LEVEL}")
endif()
include("$ENV{ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake")

# Let the NDK supply the CMake compiler target. cmake-rs also copies the
# cc-rs target flags, which would override the sysroot in try_compile.
foreach(lang C CXX ASM)
    string(REGEX REPLACE "--target=[^ ]+" "" CMAKE_${lang}_FLAGS "${CMAKE_${lang}_FLAGS}")
endforeach()
