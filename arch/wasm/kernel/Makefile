# SPDX-License-Identifier: GPL-2.0-only

extra-y += vmlinux.lds

obj-y += cpu.o
ifeq ($(CONFIG_KW_NATIVE),y)
obj-y += native.o native_user.o native_devices.o $(if $(filter aarch64,$(KW_NATIVE)),switch-arm64.o,switch.o)
ifndef CONFIG_BPF_EVENTS
obj-$(CONFIG_BPF_SYSCALL) += bpf_helpers.o
endif
obj-$(CONFIG_BPF_JIT) += bpf_memory.o
CFLAGS_bpf_memory.o += -I$(KW_INCLUDE)
ifeq ($(CONFIG_KW_BPF_JIT_X86),y)
obj-$(CONFIG_BPF_JIT) += bpf_jit_x86.o bpf_timed_x86.o
endif
ifeq ($(CONFIG_KW_BPF_JIT_ARM64),y)
obj-$(CONFIG_BPF_JIT) += bpf_jit_arm64.o bpf_insn_arm64.o bpf_timed_arm64.o
CFLAGS_bpf_jit_arm64.o += -I$(src)/bpf_arm64
CFLAGS_bpf_insn_arm64.o += -I$(src)/bpf_arm64
endif
obj-$(CONFIG_BPF_SYSCALL) += bpf_code_test.o
obj-$(CONFIG_XDP_SOCKETS) += kwumem.o
CFLAGS_native.o += -I$(KW_INCLUDE)
CFLAGS_native_user.o += -I$(KW_INCLUDE)
CFLAGS_native_devices.o += -I$(KW_INCLUDE)

# Native requests carry the host's Linux numbers. Keep the generated
# namespace separate from the arm64 numbers used by emulated tasks.
ifeq ($(KW_NATIVE),x86_64)
ifndef CONFIG_KW_X64_ABI
targets += native_unistd.h
CFLAGS_native_user.o += -I$(obj)
quiet_cmd_native_nr = SYSHDR  $@
      cmd_native_nr = $(CONFIG_SHELL) $(srctree)/scripts/syscallhdr.sh \
	--abis common,64 --emit-nr --prefix native_ $< $@
$(obj)/native_unistd.h: $(srctree)/arch/x86/entry/syscalls/syscall_64.tbl \
		       $(srctree)/scripts/syscallhdr.sh FORCE
	$(call if_changed,native_nr)
$(obj)/native_user.o: $(obj)/native_unistd.h
endif
endif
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
obj-$(CONFIG_BPF_SYSCALL) += bpf_code_test.o
CFLAGS_native.o += -DKW_NO_EMU
endif
