cmake_minimum_required(VERSION 3.20)
project(KEVLAR LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR "KEVLAR targets Windows x64 APIs and MSVC SEH (__try/__except).")
endif()

set(KEVLAR_VCPKG_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/vcpkg_installed/x64-windows")
if(EXISTS "${KEVLAR_VCPKG_ROOT}")
    list(PREPEND CMAKE_PREFIX_PATH "${KEVLAR_VCPKG_ROOT}")
endif()

find_package(Zydis CONFIG QUIET)
find_package(Zycore CONFIG QUIET)

if(TARGET Zydis::Zydis)
    set(KEVLAR_ZYDIS_TARGET Zydis::Zydis)
else()
    find_path(ZYDIS_INCLUDE_DIR Zydis/Zydis.h HINTS "${KEVLAR_VCPKG_ROOT}/include" REQUIRED)
    find_library(ZYDIS_LIBRARY Zydis HINTS "${KEVLAR_VCPKG_ROOT}/lib" REQUIRED)
    find_library(ZYCORE_LIBRARY Zycore HINTS "${KEVLAR_VCPKG_ROOT}/lib" REQUIRED)
    add_library(kevlar_zydis INTERFACE)
    target_include_directories(kevlar_zydis INTERFACE "${ZYDIS_INCLUDE_DIR}")
    target_link_libraries(kevlar_zydis INTERFACE "${ZYDIS_LIBRARY}" "${ZYCORE_LIBRARY}")
    set(KEVLAR_ZYDIS_TARGET kevlar_zydis)
endif()

find_path(UNICORN_INCLUDE_DIR unicorn/unicorn.h HINTS "${KEVLAR_VCPKG_ROOT}/include" REQUIRED)
find_library(UNICORN_LIBRARY unicorn HINTS "${KEVLAR_VCPKG_ROOT}/lib" REQUIRED)

add_library(Logger STATIC
    libs/Logger/Logger.cpp
    libs/Logger/Logger.h
)
target_include_directories(Logger PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/libs")
target_compile_definitions(Logger PRIVATE UNICODE _UNICODE _CRT_SECURE_NO_WARNINGS)

add_library(SymParser STATIC
    libs/SymParser/symparser.cpp
    libs/SymParser/symparser.hpp
    libs/SymParser/structs.hpp
    libs/SymParser/util.hpp
)
target_include_directories(SymParser PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/libs")
target_link_libraries(SymParser PUBLIC Logger urlmon)
target_compile_definitions(SymParser PRIVATE UNICODE _UNICODE _CRT_SECURE_NO_WARNINGS)
target_compile_features(SymParser PRIVATE cxx_std_23)

add_library(PEMapper STATIC
    libs/PEMapper/pefile.cpp
    libs/PEMapper/pefile.h
    libs/PEMapper/pe_view.h
)
target_include_directories(PEMapper PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/libs")
target_link_libraries(PEMapper PUBLIC Logger SymParser)
target_compile_definitions(PEMapper PRIVATE UNICODE _UNICODE _CRT_SECURE_NO_WARNINGS)

set(KEVLAR_SOURCES
    KEVLAR/core/exec/unicorn_engine.cpp
    KEVLAR/core/exec/unicorn_engine_cpu_setup.cpp
    KEVLAR/core/exec/unicorn_engine_util.cpp
    KEVLAR/core/exec/unicorn_backend.cpp
    KEVLAR/core/exec/whp_dynload.cpp
    KEVLAR/core/exec/whp_page_tables.cpp
    KEVLAR/core/exec/whp_partition.cpp
    KEVLAR/core/exec/whp_backend.cpp
    KEVLAR/core/exec/whp_exit_dispatch.cpp
    KEVLAR/core/exec/whp_exit_fastpath.cpp
    KEVLAR/core/exec/whp_coverage.cpp
    KEVLAR/core/exec/whp_insn_traps.cpp
    KEVLAR/core/exec/whp_nested_npt.cpp
    KEVLAR/core/exec/whp_nested_svm.cpp
    KEVLAR/core/exec/emulation_loop.cpp
    KEVLAR/core/exec/timing_spoof.cpp
    KEVLAR/core/exec/module_mapper.cpp
    KEVLAR/core/exec/module_mapper_loader.cpp
    KEVLAR/core/exec/module_mapper_system.cpp
    KEVLAR/core/exec/unicorn_hooks.cpp
    KEVLAR/core/exec/unicorn_hooks_memfault.cpp
    KEVLAR/core/exec/unicorn_hooks_exception.cpp
    KEVLAR/core/exec/unicorn_hooks_portio.cpp
    KEVLAR/core/exec/unicorn_hooks_insn.cpp
    KEVLAR/core/exec/unicorn_hooks_cpuid_msr.cpp
    KEVLAR/core/exec/unicorn_hooks_msr.cpp
    KEVLAR/core/exec/unicorn_hooks_monitor.cpp
    KEVLAR/core/exec/unicorn_hooks_install.cpp
    KEVLAR/core/exec/unicorn_hooks_block.cpp
    KEVLAR/core/exec/unicorn_hooks_sysmod.cpp
    KEVLAR/core/exec/unicorn_hooks_diag_watch.cpp
    KEVLAR/core/exec/instruction_emulator.cpp
    KEVLAR/core/exec/insn_crypto.cpp
    KEVLAR/core/exec/insn_avx.cpp
    KEVLAR/core/exec/insn_avx_ext.cpp
    KEVLAR/core/exec/insn_host_step.cpp
    KEVLAR/core/exec/sse2_fastpath.cpp
    KEVLAR/core/exec/hash_fastpath.cpp
    KEVLAR/core/exception/seh_dispatch.cpp
    KEVLAR/core/exception/seh_handler_classify.cpp
    KEVLAR/core/exception/seh_unwind_helpers.cpp
    KEVLAR/core/diagnostics/diag_center.cpp
    KEVLAR/core/diagnostics/diag_center_resolver.cpp
    KEVLAR/core/diagnostics/exec_trace.cpp
    KEVLAR/core/coverage/edge_coverage.cpp
    KEVLAR/core/io/io_manager.cpp
    KEVLAR/core/io/ioctl_framing_xxtea.cpp
    KEVLAR/core/io/irp_ioctl.cpp
    KEVLAR/core/io/irp_readwrite.cpp
    KEVLAR/core/io/irp_async_pending.cpp
    KEVLAR/core/loader/environment.cpp
    KEVLAR/core/loader/kernel_structs.cpp
    KEVLAR/core/loader/nt_path_helpers.cpp
    KEVLAR/core/loader/os_layout.cpp
    KEVLAR/core/memory/unicorn_memory.cpp
    KEVLAR/core/memory/unicorn_memory_prot.cpp
    KEVLAR/core/memory/dirty_page_tracker.cpp
    KEVLAR/core/memory/guest_page_tables.cpp
    KEVLAR/core/memory/guest_page_tables_huge.cpp
    KEVLAR/core/memory/guest_pfn_database.cpp
    KEVLAR/core/object/handle_manager.cpp
    KEVLAR/core/process/unicorn_threading.cpp
    KEVLAR/core/registry/virtual_fs.cpp
    KEVLAR/core/runtime/subsystem_registry.cpp
    KEVLAR/core/debug/dbg_print.cpp
    KEVLAR/core/debug/dbg_misc.cpp
    KEVLAR/core/debug/dbg_render.cpp
    KEVLAR/core/debug/dbg_bugcheck.cpp
    KEVLAR/core/debug/gdb_stub.cpp
    KEVLAR/core/debug/gdb_stub_rsp.cpp
    KEVLAR/core/debug/gdb_stub_commands.cpp
    KEVLAR/api/ke/ke_apc.cpp
    KEVLAR/api/ke/ke_affinity_bound.cpp
    KEVLAR/api/ke/ke_event.cpp
    KEVLAR/api/ke/ke_timer.cpp
    KEVLAR/api/ke/ke_sync.cpp
    KEVLAR/api/ke/ke_misc.cpp
    KEVLAR/api/ke/ke_ipi_broadcast.cpp
    KEVLAR/api/ke/ke_cpu_pmu.cpp
    KEVLAR/api/ex/ex_pool.cpp
    KEVLAR/api/ex/ex_sync.cpp
    KEVLAR/api/ex/ex_pushlock.cpp
    KEVLAR/api/ex/ex_rundown_queue.cpp
    KEVLAR/api/ex/ex_runonce_lists.cpp
    KEVLAR/api/ex/ex_misc.cpp
    KEVLAR/api/ex/ex_timer.cpp
    KEVLAR/api/ex/ex_wnf_feature.cpp
    KEVLAR/api/etw/etw_trace.cpp
    KEVLAR/api/etw/pcw_counters.cpp
    KEVLAR/api/etw/wpp_wmi.cpp
    KEVLAR/api/etw/io_wmi_power.cpp
    KEVLAR/api/mm/mm_pool.cpp
    KEVLAR/api/mm/mm_mdl.cpp
    KEVLAR/api/mm/mm_virtual.cpp
    KEVLAR/api/mm/mm_pagable_verifier.cpp
    KEVLAR/api/mm/mm_ex_ext.cpp
    KEVLAR/api/io/io_device.cpp
    KEVLAR/api/io/io_dma_pofx.cpp
    KEVLAR/api/io/io_driver_ext.cpp
    KEVLAR/api/io/io_driver_info.cpp
    KEVLAR/api/io/io_pnp_ifc.cpp
    KEVLAR/api/io/io_controller.cpp
    KEVLAR/api/io/io_irp_builders.cpp
    KEVLAR/api/io/io_removelock_wdm.cpp
    KEVLAR/api/io/io_csq_reinit.cpp
    KEVLAR/api/io/io_workitem.cpp
    KEVLAR/api/io/io_misc_ext.cpp
    KEVLAR/api/io/io_storage_ioctl.cpp
    KEVLAR/api/io/flt_filter.cpp
    KEVLAR/api/io/flt_snapshot.cpp
    KEVLAR/api/io/flt_comm_and_context.cpp
    KEVLAR/api/io/flt_ecp_and_info.cpp
    KEVLAR/api/io/flt_pushlock_name.cpp
    KEVLAR/api/nt/nt_query.cpp
    KEVLAR/api/nt/nt_query_firmware.cpp
    KEVLAR/api/nt/nt_query_process.cpp
    KEVLAR/api/nt/nt_file.cpp
    KEVLAR/api/nt/nt_file_ops.cpp
    KEVLAR/api/nt/nt_registry.cpp
    KEVLAR/api/nt/nt_reg_notify.cpp
    KEVLAR/api/nt/nt_memory.cpp
    KEVLAR/api/nt/nt_memory_phys.cpp
    KEVLAR/api/nt/nt_section.cpp
    KEVLAR/api/nt/nt_ktm.cpp
    KEVLAR/api/ps/ps_process.cpp
    KEVLAR/api/ps/ps_notify.cpp
    KEVLAR/api/ps/ps_silo_prefix.cpp
    KEVLAR/api/ps/se_token.cpp
    KEVLAR/api/ps/se_sddl.cpp
    KEVLAR/api/ps/se_security_ops.cpp
    KEVLAR/api/ps/ci_hal_counters.cpp
    KEVLAR/api/ps/ci_policy.cpp
    KEVLAR/api/ps/ob_se_ext.cpp
    KEVLAR/api/cng/cng_bcrypt.cpp
    KEVLAR/api/tbs/tbs_tpm.cpp
    KEVLAR/api/tbs/tbs_tpm_commands.cpp
    KEVLAR/api/ob/ob_object.cpp
    KEVLAR/api/ob/ob_callbacks.cpp
    KEVLAR/api/ob/ob_directory.cpp
    KEVLAR/api/ob/cm_callback.cpp
    KEVLAR/api/ob/cm_key_objects.cpp
    KEVLAR/api/rtl/rtl_string.cpp
    KEVLAR/api/rtl/rtl_misc.cpp
    KEVLAR/api/rtl/rtl_compress.cpp
    KEVLAR/api/rtl/rtl_registry.cpp
    KEVLAR/api/rtl/rtl_bitmap_avl.cpp
    KEVLAR/api/rtl/rtl_rbtree_hash.cpp
    KEVLAR/api/rtl/rtl_ver_crt.cpp
    KEVLAR/api/rtl/rtl_generic_ext.cpp
    KEVLAR/api/rtl/crt_string.cpp
    KEVLAR/api/rtl/crt_string_ops.cpp
    KEVLAR/api/wdf/wdf_loader.cpp
    KEVLAR/api/wdf/wdf_core.cpp
    KEVLAR/api/wdf/wdf_device.cpp
    KEVLAR/api/wdf/wdf_core_util.cpp
    KEVLAR/api/wdf/wdf_io_sync.cpp
    KEVLAR/api/net/net_ndis.cpp
    KEVLAR/api/net/net_ndis_ext.cpp
    KEVLAR/api/net/net_nmr.cpp
    KEVLAR/api/net/net_wfp_wsk.cpp
    KEVLAR/host/main/kevlar.cpp
    KEVLAR/host/main/kevlar_cli.cpp
    KEVLAR/host/main/kevlar_vreg_seed.cpp
    KEVLAR/host/config/mini_json.cpp
    KEVLAR/host/snapshot/kevlar_snapshot.cpp
    KEVLAR/host/snapshot/kevlar_snapshot_v4.cpp
    KEVLAR/host/snapshot/kevlar_snapshot_trace.cpp
    KEVLAR/host/snapshot/kevlar_ioctl_replay.cpp
    KEVLAR/host/snapshot/kevlar_replay_flt.cpp
    KEVLAR/host/snapshot/kevlar_replay_net.cpp
    KEVLAR/host/snapshot/kevlar_replay_ob.cpp
    KEVLAR/host/snapshot/kevlar_replay_sys.cpp
    KEVLAR/host/snapshot/kevlar_replay_dirty.cpp
    KEVLAR/host/telemetry/kevlar_telemetry.cpp
    KEVLAR/host/telemetry/kevlar_telemetry_ext.cpp
    KEVLAR/host/providers/provider.cpp
    KEVLAR/host/providers/ntoskrnl_provider.cpp
    KEVLAR/host/providers/ntoskrnl_exports_table.cpp
    KEVLAR/host/providers/static_export_provider.cpp
)

set(KEVLAR_CORE_SOURCES ${KEVLAR_SOURCES})
list(REMOVE_ITEM KEVLAR_CORE_SOURCES KEVLAR/host/main/kevlar.cpp)

add_library(kevlar_core OBJECT ${KEVLAR_CORE_SOURCES})
target_include_directories(kevlar_core PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/KEVLAR"
    "${CMAKE_CURRENT_SOURCE_DIR}/libs"
    "${UNICORN_INCLUDE_DIR}"
)
target_link_libraries(kevlar_core PRIVATE
    Logger
    PEMapper
    SymParser
    ${KEVLAR_ZYDIS_TARGET}
    "${UNICORN_LIBRARY}"
    bcrypt
    ws2_32
)
target_compile_definitions(kevlar_core PRIVATE
    UNICODE
    _UNICODE
    _CRT_SECURE_NO_WARNINGS
    _SILENCE_ALL_CXX17_DEPRECATION_WARNINGS
)

add_executable(KEVLAR
    KEVLAR/host/main/kevlar.cpp
    $<TARGET_OBJECTS:kevlar_core>
)
target_include_directories(KEVLAR PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/KEVLAR"
    "${CMAKE_CURRENT_SOURCE_DIR}/libs"
    "${UNICORN_INCLUDE_DIR}"
)
target_link_libraries(KEVLAR PRIVATE
    Logger
    PEMapper
    SymParser
    ${KEVLAR_ZYDIS_TARGET}
    "${UNICORN_LIBRARY}"
    bcrypt
    ws2_32
)
target_compile_definitions(KEVLAR PRIVATE
    UNICODE
    _UNICODE
    _CRT_SECURE_NO_WARNINGS
    _SILENCE_ALL_CXX17_DEPRECATION_WARNINGS
)
if(MSVC)
    set(KEVLAR_SEH_SOURCES
        KEVLAR/api/ex/ex_pool.cpp
        KEVLAR/api/io/io_device.cpp
        KEVLAR/api/ke/ke_timer.cpp
        KEVLAR/api/nt/nt_file.cpp
        KEVLAR/api/nt/nt_query.cpp
        KEVLAR/api/ps/ps_process.cpp
        KEVLAR/core/debug/dbg_bugcheck.cpp
        KEVLAR/core/exec/emulation_loop.cpp
        KEVLAR/core/exec/insn_host_step.cpp
        KEVLAR/core/exec/unicorn_hooks.cpp
        KEVLAR/core/io/io_manager.cpp
        KEVLAR/core/io/irp_ioctl.cpp
        KEVLAR/core/io/irp_readwrite.cpp
        KEVLAR/core/process/unicorn_threading.cpp
        KEVLAR/host/snapshot/kevlar_snapshot.cpp
    )
    string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
    foreach(_lib IN ITEMS Logger SymParser PEMapper)
        target_compile_options(${_lib} PRIVATE /EHsc /MP)
    endforeach()
    option(KEVLAR_ENABLE_LTCG "Enable Link-Time Code Generation in Release" ON)
    set(KEVLAR_LTCG_COMPILE "")
    set(KEVLAR_LTCG_LINK "")
    if(KEVLAR_ENABLE_LTCG)
        set(KEVLAR_LTCG_COMPILE "/GL")
        set(KEVLAR_LTCG_LINK "/LTCG:incremental")
    endif()
    target_compile_options(kevlar_core PRIVATE
        /W3
        /permissive-
        /MP
        /wd4005
        $<$<CONFIG:Release>:/Oi /Ot /Gy ${KEVLAR_LTCG_COMPILE} /arch:AVX2>
    )
    target_compile_options(KEVLAR PRIVATE
        /EHsc
        /W3
        /permissive-
        /MP
        /wd4005
        $<$<CONFIG:Release>:/Oi /Ot /Gy ${KEVLAR_LTCG_COMPILE} /arch:AVX2>
    )
    target_link_options(KEVLAR PRIVATE
        $<$<CONFIG:Release>:${KEVLAR_LTCG_LINK} /OPT:REF /OPT:ICF>
    )
    target_precompile_headers(kevlar_core PRIVATE KEVLAR/include/kevlar_pch.h)
    foreach(_src IN LISTS KEVLAR_CORE_SOURCES)
        if(_src MATCHES "\\.cpp$")
            if(_src IN_LIST KEVLAR_SEH_SOURCES)
                set_source_files_properties("${_src}" PROPERTIES
                    COMPILE_OPTIONS "/EHa"
                    SKIP_PRECOMPILE_HEADERS ON
                )
            else()
                set_source_files_properties("${_src}" PROPERTIES COMPILE_OPTIONS "/EHsc")
            endif()
        endif()
    endforeach()
endif()

add_executable(kevlar_cpp_unit_tests
    tests/cpp/test_kevlar_unit.cpp
    KEVLAR/core/exec/whp_dynload.cpp
    KEVLAR/core/memory/dirty_page_tracker.cpp
    KEVLAR/host/config/mini_json.cpp
    KEVLAR/core/exec/whp_coverage.cpp
    KEVLAR/core/exec/whp_insn_traps.cpp
    KEVLAR/core/exec/whp_nested_npt.cpp
    KEVLAR/core/exec/whp_nested_svm.cpp
    KEVLAR/core/io/ioctl_framing_xxtea.cpp
    KEVLAR/core/runtime/subsystem_registry.cpp
)
target_include_directories(kevlar_cpp_unit_tests PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/KEVLAR"
    "${CMAKE_CURRENT_SOURCE_DIR}/libs"
)
target_link_libraries(kevlar_cpp_unit_tests PRIVATE
    Logger
    PEMapper
    SymParser
    ${KEVLAR_ZYDIS_TARGET}
)
target_compile_definitions(kevlar_cpp_unit_tests PRIVATE
    UNICODE
    _UNICODE
    _CRT_SECURE_NO_WARNINGS
    _SILENCE_ALL_CXX17_DEPRECATION_WARNINGS
)
if(MSVC)
    target_compile_options(kevlar_cpp_unit_tests PRIVATE /EHsc /MP /W3 /permissive-)
endif()

add_executable(zydis_classifier
    zydis_classifier/main.cpp
)
set_target_properties(zydis_classifier PROPERTIES OUTPUT_NAME zydis_vm_classifier)
target_include_directories(zydis_classifier PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/libs")
target_link_libraries(zydis_classifier PRIVATE ${KEVLAR_ZYDIS_TARGET})
if(MSVC)
    target_compile_options(zydis_classifier PRIVATE /EHsc /MP)
endif()

if(WIN32)
    add_custom_command(TARGET KEVLAR POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E
            "$<IF:$<BOOL:$<TARGET_RUNTIME_DLLS:KEVLAR>>,copy_if_different,true>"
            "$<$<BOOL:$<TARGET_RUNTIME_DLLS:KEVLAR>>:$<TARGET_RUNTIME_DLLS:KEVLAR>>"
            "$<$<BOOL:$<TARGET_RUNTIME_DLLS:KEVLAR>>:$<TARGET_FILE_DIR:KEVLAR>>"
        COMMAND_EXPAND_LISTS
    )
    add_custom_command(TARGET zydis_classifier POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E
            "$<IF:$<BOOL:$<TARGET_RUNTIME_DLLS:zydis_classifier>>,copy_if_different,true>"
            "$<$<BOOL:$<TARGET_RUNTIME_DLLS:zydis_classifier>>:$<TARGET_RUNTIME_DLLS:zydis_classifier>>"
            "$<$<BOOL:$<TARGET_RUNTIME_DLLS:zydis_classifier>>:$<TARGET_FILE_DIR:zydis_classifier>>"
        COMMAND_EXPAND_LISTS
    )
    set(KEVLAR_CFG_BIN_REL "${KEVLAR_VCPKG_ROOT}/bin")
    set(KEVLAR_CFG_BIN_DBG "${KEVLAR_VCPKG_ROOT}/debug/bin")
    foreach(_dll IN ITEMS unicorn.dll Zydis.dll Zycore.dll)
        if(EXISTS "${KEVLAR_CFG_BIN_DBG}/${_dll}" AND EXISTS "${KEVLAR_CFG_BIN_REL}/${_dll}")
            set(_dll_src "$<IF:$<CONFIG:Debug>,${KEVLAR_CFG_BIN_DBG}/${_dll},${KEVLAR_CFG_BIN_REL}/${_dll}>")
        elseif(EXISTS "${KEVLAR_CFG_BIN_REL}/${_dll}")
            set(_dll_src "${KEVLAR_CFG_BIN_REL}/${_dll}")
        elseif(EXISTS "${KEVLAR_CFG_BIN_DBG}/${_dll}")
            set(_dll_src "${KEVLAR_CFG_BIN_DBG}/${_dll}")
        else()
            set(_dll_src "")
        endif()
        if(NOT "${_dll_src}" STREQUAL "")
            add_custom_command(TARGET KEVLAR POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${_dll_src}"
                    "$<TARGET_FILE_DIR:KEVLAR>/${_dll}"
            )
            if(NOT "${_dll}" STREQUAL "unicorn.dll")
                add_custom_command(TARGET zydis_classifier POST_BUILD
                    COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        "${_dll_src}"
                        "$<TARGET_FILE_DIR:zydis_classifier>/${_dll}"
                )
            endif()
        endif()
    endforeach()
endif()

enable_testing()
add_test(
    NAME kevlar_cpp_unit_tests
    COMMAND $<TARGET_FILE:kevlar_cpp_unit_tests>
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
)
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
    file(GLOB _KEVLAR_TEST_FILES "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_kevlar_*.py")
    list(SORT _KEVLAR_TEST_FILES)
    foreach(_test_file IN LISTS _KEVLAR_TEST_FILES)
        get_filename_component(_test_name "${_test_file}" NAME_WE)
        add_test(
            NAME "${_test_name}"
            COMMAND ${Python3_EXECUTABLE} -m unittest "${_test_name}"
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        )
        set_tests_properties("${_test_name}" PROPERTIES
            ENVIRONMENT "KEVLAR_EXE=$<TARGET_FILE:KEVLAR>;PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        string(TOLOWER "${_test_name}" _test_name_low)
        if(_test_name_low MATCHES "gdb")
            set_tests_properties("${_test_name}" PROPERTIES RESOURCE_LOCK gdb)
        endif()
    endforeach()
endif()

option(KEVLAR_BUILD_PDB_LAYOUT "Build optional DIA-based pdb_layout struct offset generator" ON)
if(KEVLAR_BUILD_PDB_LAYOUT AND WIN32)
    set(_KEVLAR_DIA_ROOT "")
    if(DEFINED ENV{VSINSTALLDIR} AND EXISTS "$ENV{VSINSTALLDIR}/DIA SDK/include/dia2.h")
        set(_KEVLAR_DIA_ROOT "$ENV{VSINSTALLDIR}/DIA SDK")
    else()
        find_program(_VSWHERE_EXE vswhere PATHS "$ENV{ProgramFiles\(x86\)}/Microsoft Visual Studio/Installer")
        if(_VSWHERE_EXE)
            execute_process(
                COMMAND "${_VSWHERE_EXE}" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
                OUTPUT_VARIABLE _VS_INSTALL_PATH
                OUTPUT_STRIP_TRAILING_WHITESPACE
                ERROR_QUIET
            )
            if(_VS_INSTALL_PATH AND EXISTS "${_VS_INSTALL_PATH}/DIA SDK/include/dia2.h")
                set(_KEVLAR_DIA_ROOT "${_VS_INSTALL_PATH}/DIA SDK")
            endif()
        endif()
    endif()
    if(_KEVLAR_DIA_ROOT AND EXISTS "${_KEVLAR_DIA_ROOT}/lib/amd64/diaguids.lib")
        add_executable(pdb_layout tools/pdb_layout/pdb_layout.cpp)
        target_include_directories(pdb_layout PRIVATE "${_KEVLAR_DIA_ROOT}/include")
        target_link_libraries(pdb_layout PRIVATE "${_KEVLAR_DIA_ROOT}/lib/amd64/diaguids.lib" ole32 oleaut32)
        if(MSVC)
            target_compile_options(pdb_layout PRIVATE /EHsc /MP)
        endif()
        if(EXISTS "${_KEVLAR_DIA_ROOT}/bin/amd64/msdia140.dll")
            add_custom_command(TARGET pdb_layout POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${_KEVLAR_DIA_ROOT}/bin/amd64/msdia140.dll"
                    "$<TARGET_FILE_DIR:pdb_layout>/msdia140.dll"
            )
        endif()
    else()
        message(STATUS "DIA SDK not found; skipping optional pdb_layout target")
    endif()
endif()
