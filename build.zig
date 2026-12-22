const std = @import("std");

pub fn build(b: *std.Build) void {
    var target = b.standardTargetOptions(.{});
    const with_benchmark: bool = b.option(bool, "with-benchmark", "Compile benchmark") orelse false;

    // Keep WebAssembly AES fast and constant-time when no CPU is specified.
    const wasm_relaxed = b.option(
        bool,
        "wasm-relaxed-simd",
        "Use relaxed SIMD on WebAssembly targets (default: true)",
    ) orelse true;
    if (target.result.cpu.arch.isWasm() and target.query.cpu_model == .determined_by_arch_os) {
        var query = target.query;
        query.cpu_features_add.addFeature(@intFromEnum(std.Target.wasm.Feature.simd128));
        if (wasm_relaxed) {
            query.cpu_features_add.addFeature(@intFromEnum(std.Target.wasm.Feature.relaxed_simd));
        }
        target = b.resolveTargetQuery(query);
    }
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseFast });
    const version = std.SemanticVersion.parse("0.10.8") catch unreachable;
    const linkage = b.option(std.builtin.LinkMode, "linkage", "Link mode") orelse .static;

    const lib = b.addLibrary(.{
        .name = "aegis",
        .version = version,
        .linkage = linkage,
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .strip = true,
            .link_libc = true,
        }),
    });

    const lib_options = b.addOptions();

    const favor_performance: bool = b.option(bool, "favor-performance", "Favor performance over side channel mitigations") orelse false;
    lib_options.addOption(bool, "favor_performance", favor_performance);
    if (favor_performance) {
        lib.root_module.addCMacro("FAVOR_PERFORMANCE", "1");
    }

    lib_options.addOption(bool, "benchmark", with_benchmark);

    lib.root_module.addIncludePath(b.path("src/include"));

    const source_files = &.{
        "src/aegis128l/aegis128l_aesni.c",
        "src/aegis128l/aegis128l_altivec.c",
        "src/aegis128l/aegis128l_neon_aes.c",
        "src/aegis128l/aegis128l_neon_sha3.c",
        "src/aegis128l/aegis128l_soft.c",
        "src/aegis128l/aegis128l.c",

        "src/aegis128x2/aegis128x2_aesni.c",
        "src/aegis128x2/aegis128x2_altivec.c",
        "src/aegis128x2/aegis128x2_avx2.c",
        "src/aegis128x2/aegis128x2_neon_aes.c",
        "src/aegis128x2/aegis128x2_soft.c",
        "src/aegis128x2/aegis128x2.c",

        "src/aegis128x4/aegis128x4_aesni.c",
        "src/aegis128x4/aegis128x4_altivec.c",
        "src/aegis128x4/aegis128x4_avx2.c",
        "src/aegis128x4/aegis128x4_avx512.c",
        "src/aegis128x4/aegis128x4_neon_aes.c",
        "src/aegis128x4/aegis128x4_soft.c",
        "src/aegis128x4/aegis128x4.c",

        "src/aegis128xa/aegis128xa.c",

        "src/aegis256/aegis256_aesni.c",
        "src/aegis256/aegis256_altivec.c",
        "src/aegis256/aegis256_neon_aes.c",
        "src/aegis256/aegis256_soft.c",
        "src/aegis256/aegis256.c",

        "src/aegis256x2/aegis256x2_aesni.c",
        "src/aegis256x2/aegis256x2_altivec.c",
        "src/aegis256x2/aegis256x2_avx2.c",
        "src/aegis256x2/aegis256x2_neon_aes.c",
        "src/aegis256x2/aegis256x2_soft.c",
        "src/aegis256x2/aegis256x2.c",

        "src/aegis256x4/aegis256x4_aesni.c",
        "src/aegis256x4/aegis256x4_altivec.c",
        "src/aegis256x4/aegis256x4_avx2.c",
        "src/aegis256x4/aegis256x4_avx512.c",
        "src/aegis256x4/aegis256x4_avx512vl.c",
        "src/aegis256x4/aegis256x4_neon_aes.c",
        "src/aegis256x4/aegis256x4_soft.c",
        "src/aegis256x4/aegis256x4.c",

        "src/aegis256xa/aegis256xa.c",

        "src/common/common.c",
        "src/common/cpu.c",
        "src/common/keccak.c",
        "src/common/softaes.c",

        "src/raf/raf.c",
        "src/raf/raf_aegis128l.c",
        "src/raf/raf_aegis128x2.c",
        "src/raf/raf_aegis128x4.c",
        "src/raf/raf_aegis256.c",
        "src/raf/raf_aegis256x2.c",
        "src/raf/raf_aegis256x4.c",
        "src/raf/raf_kdf.c",
        "src/raf/raf_merkle.c",
    };

    const base_flags = .{"-std=c99"};
    const lifetime_flags = .{ "-Xclang", "-fexperimental-lifetime-safety-c", "-Werror=lifetime-safety" };
    const has_lifetime_safety = @hasDecl(std.Build, "runFallible") and b.runFallible(&(.{
        b.graph.zig_exe, "clang", "-fsyntax-only", "-x", "c", "-", "-Werror=unknown-warning-option",
    } ++ lifetime_flags), .{ .stderr_behavior = .ignore }) == .success;
    lib.root_module.addCSourceFiles(.{
        .files = source_files,
        .flags = if (has_lifetime_safety) &(base_flags ++ lifetime_flags) else &base_flags,
    });

    // This declares intent for the executable to be installed into the
    // standard location when the user invokes the "install" step (the default
    // step when running `zig build`).
    b.installArtifact(lib);

    b.installDirectory(.{
        .install_dir = .header,
        .install_subdir = "",
        .source_dir = b.path("src/include"),
    });

    const test_step = b.step("test", "Run library tests");

    const aegis_mod, const keccak_mod = if (@hasDecl(std.Build, "addTranslateC")) mods: {
        const aegis_h = b.addTranslateC(.{
            .root_source_file = b.path("src/include/aegis.h"),
            .target = target,
            .optimize = .Debug,
        });
        aegis_h.addIncludePath(b.path("src/include"));

        const keccak_h = b.addTranslateC(.{
            .root_source_file = b.path("src/common/keccak.h"),
            .target = target,
            .optimize = .Debug,
        });
        keccak_h.addIncludePath(b.path("src/common"));
        break :mods .{ aegis_h.createModule(), keccak_h.createModule() };
    } else mods: {
        const dep = (if (with_benchmark)
            b.dependency("translate_c", .{})
        else
            b.dependencyStep(test_step, "translate_c", .{})) orelse return;
        const translate_c = lazyImportTranslateC() orelse return;

        const aegis_h: translate_c.Translator = .init(b, dep, .{
            .c_source_file = b.path("src/include/aegis.h"),
            .target = target,
            .optimize = .Debug,
            .default_init = true,
        });
        aegis_h.addIncludePath(b.path("src/include"));

        const keccak_h: translate_c.Translator = .init(b, dep, .{
            .c_source_file = b.path("src/common/keccak.h"),
            .target = target,
            .optimize = .Debug,
            .default_init = true,
        });
        keccak_h.addIncludePath(b.path("src/common"));
        break :mods .{ aegis_h.mod, keccak_h.mod };
    };

    const main_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/test/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "aegis", .module = aegis_mod },
            },
        }),
    });
    main_tests.root_module.linkLibrary(lib);
    const run_main_tests = b.addRunArtifact(main_tests);

    const raf_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/test/raf_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "aegis", .module = aegis_mod },
            },
        }),
    });
    raf_tests.root_module.linkLibrary(lib);
    const run_raf_tests = b.addRunArtifact(raf_tests);

    const kdf_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/test/kdf_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "kdf", .module = keccak_mod },
            },
        }),
    });
    kdf_tests.root_module.linkLibrary(lib);
    const run_kdf_tests = b.addRunArtifact(kdf_tests);

    test_step.dependOn(&run_main_tests.step);
    test_step.dependOn(&run_raf_tests.step);
    test_step.dependOn(&run_kdf_tests.step);

    if (with_benchmark) {
        const benchmark = b.addExecutable(.{
            .name = "benchmark",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/test/benchmark.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "aegis", .module = aegis_mod },
                },
            }),
        });
        benchmark.root_module.linkLibrary(lib);
        b.installArtifact(benchmark);
    }
}

// Same as b.lazyImport(@This(), "translate_c"), except that it also works when
// this package is used as a dependency.
// Zig 0.18's lazyImport() returns the wrong build.zig in that case:
// https://codeberg.org/ziglang/zig/issues/37985
fn lazyImportTranslateC() ?type {
    const runner = @import("root");
    const deps = runner.dependencies;
    const own_deps = if (runner.root == @This()) deps.root_deps else for (@typeInfo(deps.packages).@"struct".decl_names) |name| {
        const pkg = @field(deps.packages, name);
        if (@hasDecl(pkg, "build_zig") and pkg.build_zig == @This()) break pkg.deps;
    } else unreachable;
    for (own_deps) |dep| {
        if (std.mem.eql(u8, dep[0], "translate_c")) {
            const pkg = @field(deps.packages, dep[1]);
            return if (@hasDecl(pkg, "build_zig")) pkg.build_zig else null;
        }
    }
    unreachable;
}
