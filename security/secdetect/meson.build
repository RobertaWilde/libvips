# secdetect - standalone secondary encoding detector.
#
# This fragment is included by the top-level libvips meson build so the
# component and its tests are built with the repository, while the
# component itself has no dependency on libvips or any external library
# (C11 + libc; pthread only for the stress binary).  It can also be built
# standalone with the Makefile in this directory.

secdetect_inc = include_directories('include')
secdetect_c_args = ['-D_GNU_SOURCE']

libsecdetect = static_library('secdetect',
    'src/secdetect.c',
    include_directories: secdetect_inc,
    c_args: secdetect_c_args,
    pic: true)

secdetect_dep = declare_dependency(
    link_with: libsecdetect,
    include_directories: secdetect_inc)

secdetect_cli_exe = executable('secdetect',
    'src/secdetect_cli.c',
    link_with: libsecdetect,
    include_directories: secdetect_inc,
    c_args: secdetect_c_args)

secdetect_test_exe = executable('secdetect_test',
    'tests/secdetect_test.c',
    link_with: libsecdetect,
    include_directories: secdetect_inc,
    c_args: secdetect_c_args)

secdetect_threads_exe = executable('secdetect_threads',
    'tests/thread_stress.c',
    link_with: libsecdetect,
    include_directories: secdetect_inc,
    c_args: secdetect_c_args,
    dependencies: dependency('threads'))

secdetect_bench_exe = executable('bench_secdetect',
    'tests/bench_secdetect.c',
    'tests/outer_baseline.c',
    link_with: libsecdetect,
    include_directories: secdetect_inc,
    c_args: secdetect_c_args)

test('secdetect-unit', secdetect_test_exe)
test('secdetect-threads', secdetect_threads_exe)
