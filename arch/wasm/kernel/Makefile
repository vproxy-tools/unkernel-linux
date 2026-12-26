# SPDX-License-Identifier: GPL-2.0-only

extra-y += vmlinux.lds

obj-y += cpu.o
ifeq ($(CONFIG_KW_NATIVE),y)
obj-y += native.o native_user.o native_devices.o $(if $(filter aarch64,$(KW_NATIVE)),switch-arm64.o,switch.o)
CFLAGS_native.o += -I$(KW_INCLUDE)
CFLAGS_native_user.o += -I$(KW_INCLUDE)
CFLAGS_native_devices.o += -I$(KW_INCLUDE)
else
obj-y += entry.o
obj-y += head.o
endif
obj-y += irq.o
obj-y += irqflags.o
obj-$(CONFIG_KW_PARK) += park.o
obj-y += process.o
obj-y += prof.o
obj-y += ptrace.o
ifneq ($(CONFIG_KW_NATIVE),y)
obj-y += random.o
endif
obj-y += reboot.o
obj-y += setup.o
obj-$(CONFIG_SMP) += smp.o wait.o
obj-y += signal.o
obj-y += sync.o
obj-y += sys.o
obj-y += syscall_table.o
obj-y += time.o
obj-y += traps.o
ifneq ($(CONFIG_KW_NATIVE),y)
obj-y += wasi.o
endif

# The kwemu guest CPU: linked from the unkernel Zig build when KWEMU= is
# given (path to libkwemu.a or kwemu.o), otherwise a stub that cannot run
# user code.
ifeq ($(KWEMU),)
obj-y += kwemu_stub.o
endif
