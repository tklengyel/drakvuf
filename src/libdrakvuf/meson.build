incdir = include_directories('../..')

libdrakvuf = static_library('drakvuf',
    'drakvuf.c',
    'vmi.c',
    'helper.c',
    'json-profile.c',
    'json-util.c',
    'linux-exports.c',
    'linux-processes.c',
    'linux.c',
    'macos.c',
    'os.c',
    'win-exports.c',
    'win-files.c',
    'win-handles.c',
    'win-processes.c',
    'win-registry.c',
    'win.c',

    include_directories : incdir,
    # may use the LibVMI calls that libdrakvuf.h poisons for plugins
    c_args : '-DLIBDRAKVUF_INTERNAL',
    dependencies : [glib, libvmi, jsonc],
    link_with : xen_helper,
    link_args : hardened_link_args
)
