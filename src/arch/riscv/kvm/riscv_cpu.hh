#ifndef __CPU_KVM_RISCV_CPU_HH__
#define __CPU_KVM_RISCV_CPU_HH__

#include <unordered_set>

#include "arch/generic/pcstate.hh"
#include "arch/riscv/isa.hh"
#include "arch/riscv/pcstate.hh"
#include "arch/riscv/regs/misc.hh"
#include "base/random.hh"
#include "cpu/kvm/base.hh"
#include "cpu/kvm/vm.hh"
#include "params/RiscvKvmCPU.hh"

struct kvm_reg_list;

namespace gem5
{

namespace RiscvISA
{
class ISA;
}

struct RiscvISAParams;
struct RiscvKvmCPUParams;

class RiscvKvmCPU : public BaseKvmCPU
{
  public:
    RiscvKvmCPU(const RiscvKvmCPUParams &params);
    ~RiscvKvmCPU() override = default;
    void startup() override;
    enum class FPMode
    {
        F,
        D
    };

  protected:
    Tick kvmRun(Tick ticks) override;
    Tick handleKvmExit() override;

    void ioctlRun() override;

    void
    stutterPC(PCStateBase &pc) const override
    {
        pc.as<RiscvISA::PCState>().setNPC(pc.instAddr());
    }
    void updateKvmState() override;
    void updateThreadContext() override;

  private:
    FPMode fpMode;
    bool kvmHasTimer = false;
    uint64_t kvmTimerFrequency;
    uint64_t vtime = 0;

    const RiscvISA::ISA &getIsa() const;
    const RiscvISAParams &getIsaParams() const;

    void kvmGetRegListAndReload();
    bool kvmGetRegList(struct kvm_reg_list &regs) const;
    bool kvmHasReg(uint64_t id) const;

    void kvmConfigureVCpu();
    void kvmSetVCpuIsa();

    Random::RandomPtr seedEntropyRange;

    std::unordered_set<uint64_t> regIds;

    uint64_t generateSeedRegValue(Random &randomObj);
    uint64_t misaExtBit(char ext);

    Tick handleKvmExitRiscvSbi();

    RegVal readCsr(RegVal csr, int id);
    void writeCsr(RegVal csr, int id, RegVal writeData);
    Tick handleKvmExitRiscvCsr();

    void updateKvmStateCore();
    void updateKvmStateFP();
    void updateKvmStateCSR();

    void updateThreadContextCore();
    void updateThreadContextFP();
    void updateThreadContextCSR();
};

} // namespace gem5

#endif
