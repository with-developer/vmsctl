# Lines of modulecmd.tcl 5.3.0 (environment-modules-5.3.0-3.el9_9): the program itself is not here.
   report {Modules Release 5.3.0\
   siteconfig {{} {/etc/environment-modules/siteconfig.tcl} 0 s}\
   extra_siteconfig {MODULES_SITECONFIG <undef> 1 s {}}\
   rcfile {MODULERCFILE <undef> 0 s}\
   if {[file isfile {/etc/environment-modules/rc}]} {
         cmdModuleSource load {/etc/environment-modules/initrc}
   if {[get-env MODULEPATH] eq {} && [get-env LOADEDMODULES] eq {}} {
