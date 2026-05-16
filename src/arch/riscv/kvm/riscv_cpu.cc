#include "arch/riscv/kvm/riscv_cpu.hh"

#include <asm/kvm.h>
#include <linux/kvm.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <memory>
#include <utility>

#include "arch/riscv/fault_codes.hh"
#include "arch/riscv/interrupts.hh"
#include "arch/riscv/isa.hh"
#include "arch/riscv/pagetable.hh"
#include "arch/riscv/regs/float.hh"
#include "arch/riscv/regs/int.hh"
#include "arch/riscv/regs/misc.hh"
#include "arch/riscv/regs/vector.hh"
#include "base/logging.hh"
#include "base/random.hh"
#include "base/types.hh"
#include "cpu/kvm/vm.hh"
#include "params/RiscvISA.hh"
#include "params/RiscvKvmCPU.hh"

#define RISCV_REG_ID_CONFIG(name)                                             \
    (KVM_REG_RISCV | KVM_REG_SIZE_U64 | KVM_REG_RISCV_CORE |                  \
     KVM_REG_RISCV_CONFIG_REG(name))

#define RISCV_REG_ID_CORE(name)                                               \
    (KVM_REG_RISCV | KVM_REG_SIZE_U64 | KVM_REG_RISCV_CORE |                  \
     KVM_REG_RISCV_CORE_REG(name))

#define RISCV_REG_ID_CSR_GENERAL(name)                                        \
    (KVM_REG_RISCV | KVM_REG_SIZE_U64 | KVM_REG_RISCV_CSR |                   \
     KVM_REG_RISCV_CSR_REG(name))
#define RISCV_REG_ID_CSR_AIA(name)                                            \
    (KVM_REG_RISCV | KVM_REG_SIZE_U64 | KVM_REG_RISCV_CSR |                   \
     KVM_REG_RISCV_CSR_AIA_REG(name))
#define RISCV_REG_ID_CSR_SMSTATEEN(name)                                      \
    (KVM_REG_RISCV | KVM_REG_SIZE_U64 | KVM_REG_RISCV_CSR |                   \
     KVM_REG_RISCV_CSR_SMSTATEEN_REG(name))

#define RISCV_REG_ID_FP_F(num)                                                \
    (KVM_REG_RISCV | KVM_REG_SIZE_U32 | KVM_REG_RISCV_FP_F |                  \
     KVM_REG_RISCV_FP_F_REG(f[num]))
#define RISCV_REG_ID_FP_F_FCSR                                                \
    (KVM_REG_RISCV | KVM_REG_SIZE_U32 | KVM_REG_RISCV_FP_F |                  \
     KVM_REG_RISCV_FP_F_REG(fcsr))

#define RISCV_REG_ID_FP_D(num)                                                \
    (KVM_REG_RISCV | KVM_REG_SIZE_U64 | KVM_REG_RISCV_FP_D |                  \
     KVM_REG_RISCV_FP_D_REG(f[num]))
#define RISCV_REG_ID_FP_D_FCSR                                                \
    (KVM_REG_RISCV | KVM_REG_SIZE_U32 | KVM_REG_RISCV_FP_D |                  \
     KVM_REG_RISCV_FP_D_REG(fcsr))

#define RISCV_REG_ID_ISA_SINGLE(ext)                                          \
    (KVM_REG_RISCV | KVM_REG_SIZE_U64 | KVM_REG_RISCV_ISA_EXT |               \
     KVM_REG_RISCV_ISA_SINGLE | (ext))

#define RISCV_REG_ID_TIMER(name)                                              \
    (KVM_REG_RISCV | KVM_REG_SIZE_U64 | KVM_REG_RISCV_TIMER |                 \
     KVM_REG_RISCV_TIMER_REG(name))

#define RISCV_REG_ID_VEC_CSR(name)                                            \
    (KVM_REG_RISCV | KVM_REG_SIZE_U64 | KVM_REG_RISCV_VECTOR |                \
     KVM_REG_RISCV_VECTOR_CSR_REG(name))

#define FOREACH_CORE_REG()                                                    \
    do {                                                                      \
        APPLY_CORE_REG(ra, int_reg::Ra);                                      \
        APPLY_CORE_REG(sp, int_reg::Sp);                                      \
        APPLY_CORE_REG(gp, int_reg::Gp);                                      \
        APPLY_CORE_REG(tp, int_reg::Tp);                                      \
        APPLY_CORE_REG(t0, int_reg::T0);                                      \
        APPLY_CORE_REG(t1, int_reg::T1);                                      \
        APPLY_CORE_REG(t2, int_reg::T2);                                      \
        APPLY_CORE_REG(s0, int_reg::S0);                                      \
        APPLY_CORE_REG(s1, int_reg::S1);                                      \
        APPLY_CORE_REG(a0, int_reg::A0);                                      \
        APPLY_CORE_REG(a1, int_reg::A1);                                      \
        APPLY_CORE_REG(a2, int_reg::A2);                                      \
        APPLY_CORE_REG(a3, int_reg::A3);                                      \
        APPLY_CORE_REG(a4, int_reg::A4);                                      \
        APPLY_CORE_REG(a5, int_reg::A5);                                      \
        APPLY_CORE_REG(a6, int_reg::A6);                                      \
        APPLY_CORE_REG(a7, int_reg::A7);                                      \
        APPLY_CORE_REG(s2, int_reg::S2);                                      \
        APPLY_CORE_REG(s3, int_reg::S3);                                      \
        APPLY_CORE_REG(s4, int_reg::S4);                                      \
        APPLY_CORE_REG(s5, int_reg::S5);                                      \
        APPLY_CORE_REG(s6, int_reg::S6);                                      \
        APPLY_CORE_REG(s7, int_reg::S7);                                      \
        APPLY_CORE_REG(s8, int_reg::S8);                                      \
        APPLY_CORE_REG(s9, int_reg::S9);                                      \
        APPLY_CORE_REG(s10, int_reg::S10);                                    \
        APPLY_CORE_REG(s11, int_reg::S11);                                    \
        APPLY_CORE_REG(t3, int_reg::T3);                                      \
        APPLY_CORE_REG(t4, int_reg::T4);                                      \
        APPLY_CORE_REG(t5, int_reg::T5);                                      \
        APPLY_CORE_REG(t6, int_reg::T6);                                      \
    } while (0)

#define FOREACH_CSR_GENERAL()                                                 \
    do {                                                                      \
        APPLY_CSR_GENERAL_REG(sstatus, MISCREG_STATUS);                       \
        APPLY_CSR_GENERAL_REG(sie, MISCREG_IE);                               \
        APPLY_CSR_GENERAL_REG(stvec, MISCREG_STVEC);                          \
        APPLY_CSR_GENERAL_REG(sscratch, MISCREG_SSCRATCH);                    \
        APPLY_CSR_GENERAL_REG(sepc, MISCREG_SEPC);                            \
        APPLY_CSR_GENERAL_REG(scause, MISCREG_SCAUSE);                        \
        APPLY_CSR_GENERAL_REG(stval, MISCREG_STVAL);                          \
        APPLY_CSR_GENERAL_REG(sip, MISCREG_IP);                               \
        APPLY_CSR_GENERAL_REG(scounteren, MISCREG_SCOUNTEREN);                \
        APPLY_CSR_GENERAL_REG(senvcfg, MISCREG_SENVCFG);                      \
    } while (0)

#define FOREACH_FP_F_REG()                                                    \
    do {                                                                      \
        APPLY_FP_F_REG(0, floatRegClass[0]);                                  \
        APPLY_FP_F_REG(1, floatRegClass[1]);                                  \
        APPLY_FP_F_REG(2, floatRegClass[2]);                                  \
        APPLY_FP_F_REG(3, floatRegClass[3]);                                  \
        APPLY_FP_F_REG(4, floatRegClass[4]);                                  \
        APPLY_FP_F_REG(5, floatRegClass[5]);                                  \
        APPLY_FP_F_REG(6, floatRegClass[6]);                                  \
        APPLY_FP_F_REG(7, floatRegClass[7]);                                  \
        APPLY_FP_F_REG(8, floatRegClass[8]);                                  \
        APPLY_FP_F_REG(9, floatRegClass[9]);                                  \
        APPLY_FP_F_REG(10, floatRegClass[10]);                                \
        APPLY_FP_F_REG(11, floatRegClass[11]);                                \
        APPLY_FP_F_REG(12, floatRegClass[12]);                                \
        APPLY_FP_F_REG(13, floatRegClass[13]);                                \
        APPLY_FP_F_REG(14, floatRegClass[14]);                                \
        APPLY_FP_F_REG(15, floatRegClass[15]);                                \
        APPLY_FP_F_REG(16, floatRegClass[16]);                                \
        APPLY_FP_F_REG(17, floatRegClass[17]);                                \
        APPLY_FP_F_REG(18, floatRegClass[18]);                                \
        APPLY_FP_F_REG(19, floatRegClass[19]);                                \
        APPLY_FP_F_REG(20, floatRegClass[20]);                                \
        APPLY_FP_F_REG(21, floatRegClass[21]);                                \
        APPLY_FP_F_REG(22, floatRegClass[22]);                                \
        APPLY_FP_F_REG(23, floatRegClass[23]);                                \
        APPLY_FP_F_REG(24, floatRegClass[24]);                                \
        APPLY_FP_F_REG(25, floatRegClass[25]);                                \
        APPLY_FP_F_REG(26, floatRegClass[26]);                                \
        APPLY_FP_F_REG(27, floatRegClass[27]);                                \
        APPLY_FP_F_REG(28, floatRegClass[28]);                                \
        APPLY_FP_F_REG(29, floatRegClass[29]);                                \
        APPLY_FP_F_REG(30, floatRegClass[30]);                                \
        APPLY_FP_F_REG(31, floatRegClass[31]);                                \
    } while (0)

#define FOREACH_FP_D_REG()                                                    \
    do {                                                                      \
        APPLY_FP_D_REG(0, floatRegClass[0]);                                  \
        APPLY_FP_D_REG(1, floatRegClass[1]);                                  \
        APPLY_FP_D_REG(2, floatRegClass[2]);                                  \
        APPLY_FP_D_REG(3, floatRegClass[3]);                                  \
        APPLY_FP_D_REG(4, floatRegClass[4]);                                  \
        APPLY_FP_D_REG(5, floatRegClass[5]);                                  \
        APPLY_FP_D_REG(6, floatRegClass[6]);                                  \
        APPLY_FP_D_REG(7, floatRegClass[7]);                                  \
        APPLY_FP_D_REG(8, floatRegClass[8]);                                  \
        APPLY_FP_D_REG(9, floatRegClass[9]);                                  \
        APPLY_FP_D_REG(10, floatRegClass[10]);                                \
        APPLY_FP_D_REG(11, floatRegClass[11]);                                \
        APPLY_FP_D_REG(12, floatRegClass[12]);                                \
        APPLY_FP_D_REG(13, floatRegClass[13]);                                \
        APPLY_FP_D_REG(14, floatRegClass[14]);                                \
        APPLY_FP_D_REG(15, floatRegClass[15]);                                \
        APPLY_FP_D_REG(16, floatRegClass[16]);                                \
        APPLY_FP_D_REG(17, floatRegClass[17]);                                \
        APPLY_FP_D_REG(18, floatRegClass[18]);                                \
        APPLY_FP_D_REG(19, floatRegClass[19]);                                \
        APPLY_FP_D_REG(20, floatRegClass[20]);                                \
        APPLY_FP_D_REG(21, floatRegClass[21]);                                \
        APPLY_FP_D_REG(22, floatRegClass[22]);                                \
        APPLY_FP_D_REG(23, floatRegClass[23]);                                \
        APPLY_FP_D_REG(24, floatRegClass[24]);                                \
        APPLY_FP_D_REG(25, floatRegClass[25]);                                \
        APPLY_FP_D_REG(26, floatRegClass[26]);                                \
        APPLY_FP_D_REG(27, floatRegClass[27]);                                \
        APPLY_FP_D_REG(28, floatRegClass[28]);                                \
        APPLY_FP_D_REG(29, floatRegClass[29]);                                \
        APPLY_FP_D_REG(30, floatRegClass[30]);                                \
        APPLY_FP_D_REG(31, floatRegClass[31]);                                \
    } while (0)

#define SBI_ERR_NOT_SUPPORTED -2

namespace gem5
{

using namespace RiscvISA;

RiscvKvmCPU::RiscvKvmCPU(const RiscvKvmCPUParams &params)
    : BaseKvmCPU(params),
      seedEntropyRange(
          Random::genRandom(static_cast<uint32_t>(Random::globalSeed)))
{}

const ISA &
RiscvKvmCPU::getIsa() const
{
    ISA *isa = dynamic_cast<ISA *>(tc->getIsaPtr());
    return *isa;
}

const RiscvISAParams &
RiscvKvmCPU::getIsaParams() const
{
    return dynamic_cast<const RiscvISAParams &>(getIsa().params());
}

const uint64_t SEED_REG_OPST_VALUE_ES16 = 0x2ULL << 30;
const uint64_t SEED_REG_ENTROPY_MASK = 0xFFFF;
const uint64_t CSR_NUM_SEED = 0x015;
const uint64_t SSTATUS_REG_MASK = SSTATUS_MASKS[RiscvISA::RV64][enums::MSU];

const uint64_t SIE_VALUE = (1ULL << INT_EXT_SUPER) | (1UL << INT_TIMER_SUPER) |
                           (1ULL << INT_SOFTWARE_SUPER);
const uint64_t SIP_GEM5_MASK = (1ULL << INT_EXT_SUPER);

uint64_t
RiscvKvmCPU::generateSeedRegValue(Random &randomObj)
{
    return SEED_REG_OPST_VALUE_ES16 |
           randomObj.random<uint16_t>(
               0, static_cast<uint16_t>(SEED_REG_ENTROPY_MASK));
}

uint64_t
RiscvKvmCPU::misaExtBit(char ext)
{
    return 1ULL << (ext - 'a');
}

bool
RiscvKvmCPU::kvmGetRegList(struct kvm_reg_list &regs) const
{
    int ret = ioctl(KVM_GET_REG_LIST, (void *)&regs);
    if (ret != -1) {
        return true;
    }

    if (errno == E2BIG) {
        return false;
    }

    panic("KVM: failed to get reg list, errno: %i.\n", errno);
}

void
RiscvKvmCPU::kvmGetRegListAndReload()
{
    kvm_reg_list regList;
    regList.n = 0;
    kvmGetRegList(regList);

    const size_t size =
        sizeof(struct kvm_reg_list) + regList.n * sizeof(uint64_t);
    struct kvm_reg_list *regs = (struct kvm_reg_list *)operator new(size);

    regs->n = regList.n;
    if (!kvmGetRegList(*regs)) {
        operator delete(regs);
        panic("KVM: failed to get reg list size, errno: %i.\n", errno);
    }

    regIds.clear();
    regIds.insert(regs->reg, regs->reg + regs->n);

    operator delete(regs);
}

bool
RiscvKvmCPU::kvmHasReg(uint64_t id) const
{
    return regIds.find(id) != regIds.end();
}

void
RiscvKvmCPU::kvmConfigureVCpu()
{
    const RegVal misa = tc->readMiscRegNoEffect(MISCREG_ISA);
    const auto &isa_params = getIsaParams();

    fatal_if(isa_params.enable_Zicbom_fs || isa_params.enable_Zicboz_fs,
             "CPU: model KVM does not support zicbom and zicboz extension.\n");

    if (kvmHasReg(RISCV_REG_ID_CONFIG(isa))) {
        setOneReg(RISCV_REG_ID_CONFIG(isa),
                  static_cast<uint64_t>(misa & ISA_EXT_MASK));
    }

    if (kvmHasReg(RISCV_REG_ID_CONFIG(mvendorid))) {
        setOneReg(
            RISCV_REG_ID_CONFIG(mvendorid),
            static_cast<uint64_t>(tc->readMiscRegNoEffect(MISCREG_VENDORID)));
    }

    if (kvmHasReg(RISCV_REG_ID_CONFIG(marchid))) {
        setOneReg(
            RISCV_REG_ID_CONFIG(marchid),
            static_cast<uint64_t>(tc->readMiscRegNoEffect(MISCREG_ARCHID)));
    }

    if (kvmHasReg(RISCV_REG_ID_CONFIG(mimpid))) {
        setOneReg(
            RISCV_REG_ID_CONFIG(mimpid),
            static_cast<uint64_t>(tc->readMiscRegNoEffect(MISCREG_IMPID)));
    }

    // if (kvmHasReg(RISCV_REG_ID_CONFIG(satp_mode))) {
    //     setOneReg(
    //         RISCV_REG_ID_CONFIG(satp_mode),
    //         static_cast<uint64_t>(AddrXlateMode::SV39)
    //     );
    // }
}

void
RiscvKvmCPU::kvmSetVCpuIsa()
{
    const std::pair<uint64_t, const char *> gem5RequiredExts[] = {
        {KVM_RISCV_ISA_EXT_ZICNTR, "zicntr"},
        {KVM_RISCV_ISA_EXT_ZICSR, "zicsr"},
        {KVM_RISCV_ISA_EXT_ZIFENCEI, "zifencei"},
        {KVM_RISCV_ISA_EXT_ZIHPM, "zihpm"},
        {KVM_RISCV_ISA_EXT_ZBA, "zba"},
        {KVM_RISCV_ISA_EXT_ZBB, "zbb"},
        {KVM_RISCV_ISA_EXT_ZBS, "zbs"},
        {KVM_RISCV_ISA_EXT_SVNAPOT, "svnapot"},
    };

    const uint64_t gem5UnsupportedExts[] = {
        KVM_RISCV_ISA_EXT_SSAIA, KVM_RISCV_ISA_EXT_SMSTATEEN,
        KVM_RISCV_ISA_EXT_V, KVM_RISCV_ISA_EXT_ZICBOM,
        KVM_RISCV_ISA_EXT_ZICBOZ};

    for (const auto &[ext, name] : gem5RequiredExts) {
        const uint64_t reg = RISCV_REG_ID_ISA_SINGLE(ext);
        fatal_if(
            !kvmHasReg(reg),
            "KVM: host does not expose the %s extension required by gem5.\n",
            name);

        setOneReg(reg, uint64_t(1));
    }

    for (const auto &ext : gem5UnsupportedExts) {
        const uint64_t reg = RISCV_REG_ID_ISA_SINGLE(ext);
        if (kvmHasReg(reg)) {
            setOneReg(reg, uint64_t(0));
        }
    }
}

void
RiscvKvmCPU::startup()
{
    BaseKvmCPU::startup();

    kvmGetRegListAndReload();
    kvmConfigureVCpu();
    kvmSetVCpuIsa();
    kvmGetRegListAndReload();

    RegVal gem5MisaReg = tc->readMiscRegNoEffect(MISCREG_ISA);

    bool modelReqD = gem5MisaReg & misaExtBit('d');
    bool modelReqF = gem5MisaReg & misaExtBit('f');
    bool modelReqV = gem5MisaReg & misaExtBit('v');

    bool kvmHasFpD = kvmHasReg(RISCV_REG_ID_FP_D(0));
    bool kvmHasFpF = kvmHasReg(RISCV_REG_ID_FP_F(0));
    kvmHasTimer = kvmHasReg(RISCV_REG_ID_TIMER(frequency));

    if (modelReqD) {
        fatal_if(!kvmHasFpD,
                 "KVM: vCPU does not support extension D expected by gem5.\n");
        fpMode = FPMode::D;
    } else if (modelReqF) {
        fatal_if(!kvmHasFpF,
                 "KVM: vCPU does not support extension F expected by gem5.\n");
        fpMode = FPMode::F;
    } else {
        fatal("CPU: current KVM model required fp extension.\n");
    }

    if (kvmHasTimer) {
        getOneReg(RISCV_REG_ID_TIMER(frequency), &kvmTimerFrequency);

        vtime = getOneRegU64(RISCV_REG_ID_TIMER(time));
    }

    if (modelReqV) {
        fatal("CPU: current KVM model does not support V extension.\n");
    } else if (kvmHasReg(RISCV_REG_ID_VEC_CSR(vstart))) {
        fatal("KVM: vCPU still includes V extension after disabling it.\n");
    }
}

Tick
RiscvKvmCPU::kvmRun(Tick ticks)
{
    uint64_t kvmSipVal = getOneRegU64(RISCV_REG_ID_CSR_GENERAL(sip));
    uint64_t gem5IpVal = tc->readMiscReg(MISCREG_IP);
    uint64_t newSipVal =
        (kvmSipVal & ~SIP_GEM5_MASK) | (gem5IpVal & SIP_GEM5_MASK);

    if (kvmSipVal != newSipVal) {
        setOneReg(RISCV_REG_ID_CSR_GENERAL(sip), newSipVal);
    }

    return BaseKvmCPU::kvmRun(ticks);
}

void
RiscvKvmCPU::ioctlRun()
{
    if (!kvmHasTimer) {
        BaseKvmCPU::ioctlRun();
        return;
    }

    setOneReg(RISCV_REG_ID_TIMER(time), vtime);

    BaseKvmCPU::ioctlRun();

    vtime = getOneRegU64(RISCV_REG_ID_TIMER(time));
}

Tick
RiscvKvmCPU::handleKvmExit()
{
    switch (getKvmRunState()->exit_reason) {
        case KVM_EXIT_RISCV_SBI:
            _status = Running;
            return handleKvmExitRiscvSbi();
        case KVM_EXIT_RISCV_CSR:
            _status = Running;
            return handleKvmExitRiscvCsr();
        default:
            return BaseKvmCPU::handleKvmExit();
    }
}

Tick
RiscvKvmCPU::handleKvmExitRiscvSbi()
{
    struct kvm_run *kvmRunState = getKvmRunState();

    kvmRunState->riscv_sbi.ret[0] =
        static_cast<unsigned long>(SBI_ERR_NOT_SUPPORTED);
    kvmRunState->riscv_sbi.ret[1] = 0;

    return 0;
}

RegVal
RiscvKvmCPU::readCsr(RegVal csr, int id)
{
    const ISA &isa = getIsa();
    RegVal readVal = tc->readMiscReg(id);

    if (csr == CSR_FCSR) {
        readVal = tc->readMiscReg(MISCREG_FFLAGS) |
                  (tc->readMiscReg(MISCREG_FRM) << FRM_OFFSET);
    }

    const auto &csr_masks = isa.getCSRMaskMap();
    const auto mask_it = csr_masks.find(csr);
    const RegVal mask =
        (mask_it == csr_masks.end()) ? ~RegVal(0) : mask_it->second;

    readVal &= mask;

    switch (csr) {
        case CSR_SIP:
        case CSR_SIE:
        case CSR_HIP:
        case CSR_HIE: {
            RegVal mideleg = tc->readMiscReg(MISCREG_MIDELEG);
            readVal &= mideleg;
            break;
        }
        case CSR_VSIP:
        case CSR_VSIE: {
            RegVal hideleg = tc->readMiscReg(MISCREG_HIDELEG);
            readVal &= hideleg;
            readVal >>= 1;
            break;
        }
        case CSR_HVIP: {
            INTERRUPT mip = tc->readMiscReg(MISCREG_IP);
            readVal |= (mip.vssi << 2);
            break;
        }
        default:
            break;
    }

    return readVal;
}

void
RiscvKvmCPU::writeCsr(RegVal csr, int id, RegVal writeData)
{
    const ISA &isa = getIsa();

    switch (csr) {
        case CSR_SIP:
        case CSR_SIE:
        case CSR_HIP:
        case CSR_HIE: {
            RegVal mideleg = tc->readMiscReg(MISCREG_MIDELEG);
            writeData &= mideleg;
            break;
        }
        case CSR_VSIP:
        case CSR_VSIE: {
            RegVal hideleg = tc->readMiscReg(MISCREG_HIDELEG);
            writeData <<= 1;
            writeData &= hideleg;
            break;
        }
        default:
            break;
    }

    auto &csr_read_masks = isa.getCSRMaskMap();
    auto &csr_write_masks = isa.getCSRWriteMaskMap();

    RegVal write_mask = ~RegVal(0);

    const auto write_mask_it = csr_write_masks.find(csr);
    if (write_mask_it != csr_write_masks.end()) {
        write_mask = write_mask_it->second;
    } else {
        const auto read_mask_it = csr_read_masks.find(csr);
        if (read_mask_it != csr_read_masks.end()) {
            write_mask = read_mask_it->second;
        }
    }

    const RegVal writeDataMasked = writeData & write_mask;

    RegVal reg_data_all = tc->readMiscReg(id);

    if (csr == CSR_FCSR) {
        reg_data_all = tc->readMiscReg(MISCREG_FFLAGS) |
                       (tc->readMiscReg(MISCREG_FRM) << FRM_OFFSET);
    }

    RegVal new_reg_data_all =
        (reg_data_all & ~write_mask) | (writeData & write_mask);

    switch (csr) {
        case CSR_FCSR:
            tc->setMiscReg(MISCREG_FFLAGS, bits(writeDataMasked, 4, 0));
            tc->setMiscReg(MISCREG_FRM, bits(writeDataMasked, 7, 5));
            break;
        case CSR_HVIP: {
            INTERRUPT mip = tc->readMiscReg(MISCREG_IP);
            mip.vssi = (new_reg_data_all & VSSI_MASK) >> 2;
            tc->setMiscReg(MISCREG_IP, mip);
            new_reg_data_all &= ~VSSI_MASK;
            tc->setMiscReg(id, new_reg_data_all);
            break;
        }
        default:
            tc->setMiscReg(id, new_reg_data_all);
            break;
    }
};

Tick
RiscvKvmCPU::handleKvmExitRiscvCsr()
{
    struct kvm_run *kvmRunState = getKvmRunState();
    uint64_t csr_num = static_cast<uint64_t>(kvmRunState->riscv_csr.csr_num);
    const auto csr_data = getIsa().getCSRDataMap();
    const auto csr_it = csr_data.find(csr_num);

    if (csr_num == CSR_NUM_SEED) {
        kvmRunState->riscv_csr.ret_value =
            generateSeedRegValue(*seedEntropyRange);
        return 0;
    }

    if (csr_it == csr_data.end()) {
        panic("KVM: Unknown CSR during KVM_EXIT_RISCV_CSR.");
    }

    RegVal oldValue = readCsr(csr_num, csr_it->second.physIndex);
    kvmRunState->riscv_csr.ret_value = oldValue;

    if (kvmRunState->riscv_csr.write_mask) {
        RegVal write_mask =
            static_cast<RegVal>(kvmRunState->riscv_csr.write_mask);
        RegVal newValue =
            static_cast<RegVal>(kvmRunState->riscv_csr.new_value);
        RegVal write_value =
            (newValue & write_mask) | (oldValue & ~write_mask);
        writeCsr(csr_num, csr_it->second.physIndex, write_value);
    }

    return 0;
}

void
RiscvKvmCPU::updateKvmState()
{
    updateKvmStateCore();
    updateKvmStateFP();
    updateKvmStateCSR();
}

void
RiscvKvmCPU::updateKvmStateCore()
{
    uint64_t pc = tc->pcState().instAddr();
    setOneReg(RISCV_REG_ID_CORE(regs.pc), pc);

#define APPLY_CORE_REG(kreg, mreg)                                            \
    do {                                                                      \
        RegVal value = tc->getReg(mreg);                                      \
        setOneReg(RISCV_REG_ID_CORE(regs.kreg), value);                       \
    } while (0)

    FOREACH_CORE_REG();

#undef APPLY_CORE_REG

    RegVal modelMode = tc->readMiscRegNoEffect(MISCREG_PRV);
    setOneReg(RISCV_REG_ID_CORE(mode),
              static_cast<uint64_t>((modelMode == PRV_U) ? KVM_RISCV_MODE_U
                                                         : KVM_RISCV_MODE_S));
}

void
RiscvKvmCPU::updateKvmStateFP()
{
    uint32_t fflags = tc->readMiscRegNoEffect(MISCREG_FFLAGS) & 0x1F;
    uint32_t frm = tc->readMiscRegNoEffect(MISCREG_FRM) & 0x7;
    uint32_t fcsr = fflags | (frm << 5);

    switch (fpMode) {
        case FPMode::F:
#define APPLY_FP_F_REG(kreg, mreg)                                            \
    do {                                                                      \
        RegVal value = tc->getReg(mreg);                                      \
        setOneReg(RISCV_REG_ID_FP_F(kreg), unboxF32(value));                  \
    } while (0)
            FOREACH_FP_F_REG();
#undef APPLY_FP_F_REG
            setOneReg(RISCV_REG_ID_FP_F_FCSR, fcsr);
            break;
        case FPMode::D:
#define APPLY_FP_D_REG(kreg, mreg)                                            \
    do {                                                                      \
        RegVal value = tc->getReg(mreg);                                      \
        setOneReg(RISCV_REG_ID_FP_D(kreg), value);                            \
    } while (0)
            FOREACH_FP_D_REG();
#undef APPLY_FP_D_REG
            setOneReg(RISCV_REG_ID_FP_D_FCSR, fcsr);
            break;
    }
}

void
RiscvKvmCPU::updateKvmStateCSR()
{
#define APPLY_CSR_GENERAL_REG(kreg, mreg)                                     \
    do {                                                                      \
        uint64_t value = tc->readMiscRegNoEffect(mreg);                       \
                                                                              \
        if (mreg == MISCREG_STATUS) {                                         \
            value &= SSTATUS_REG_MASK;                                        \
        } else if (mreg == MISCREG_IP) {                                      \
            value &= SIP_GEM5_MASK;                                           \
        } else if (mreg == MISCREG_IE) {                                      \
            value &= SIE_VALUE;                                               \
        }                                                                     \
                                                                              \
        setOneReg(RISCV_REG_ID_CSR_GENERAL(kreg), value);                     \
    } while (0)

    FOREACH_CSR_GENERAL();

#undef APPLY_CSR_GENERAL_REG
}

void
RiscvKvmCPU::updateThreadContext()
{
    updateThreadContextCore();
    updateThreadContextFP();
    updateThreadContextCSR();
}

void
RiscvKvmCPU::updateThreadContextCore()
{
    RegVal pc = getOneRegU64(RISCV_REG_ID_CORE(regs.pc));
    tc->pcState(RiscvISA::PCState(pc));

#define APPLY_CORE_REG(kreg, mreg)                                            \
    do {                                                                      \
        RegVal value = getOneRegU64(RISCV_REG_ID_CORE(regs.kreg));            \
        tc->setReg(mreg, value);                                              \
    } while (0)

    FOREACH_CORE_REG();

#undef APPLY_CORE_REG

    uint64_t kvmMode = getOneRegU64(RISCV_REG_ID_CORE(mode));
    RegVal modelMode = (kvmMode == KVM_RISCV_MODE_U) ? PRV_U : PRV_S;
    tc->setMiscRegNoEffect(MISCREG_PRV, modelMode);
}

void
RiscvKvmCPU::updateThreadContextFP()
{
    uint32_t fcsr;
    switch (fpMode) {
        case FPMode::F:
#define APPLY_FP_F_REG(kreg, mreg)                                            \
    do {                                                                      \
        uint32_t value = getOneRegU32(RISCV_REG_ID_FP_F(kreg));               \
        tc->setReg(mreg, static_cast<RegVal>(boxF32(value)));                 \
    } while (0)
            FOREACH_FP_F_REG();
#undef APPLY_FP_F_REG
            fcsr = getOneRegU32(RISCV_REG_ID_FP_F_FCSR);
            break;
        case FPMode::D:
#define APPLY_FP_D_REG(kreg, mreg)                                            \
    do {                                                                      \
        uint64_t value = getOneRegU64(RISCV_REG_ID_FP_D(kreg));               \
        tc->setReg(mreg, static_cast<RegVal>(value));                         \
    } while (0)
            FOREACH_FP_D_REG();
#undef APPLY_FP_D_REG
            fcsr = getOneRegU32(RISCV_REG_ID_FP_D_FCSR);
            break;
    }

    tc->setMiscRegNoEffect(MISCREG_FFLAGS, fcsr & 0x1F);
    tc->setMiscRegNoEffect(MISCREG_FRM, (fcsr >> 5) & 0x7);
}

void
RiscvKvmCPU::updateThreadContextCSR()
{
#define APPLY_CSR_GENERAL_REG(kreg, mreg)                                     \
    do {                                                                      \
        uint64_t value = getOneRegU64(RISCV_REG_ID_CSR_GENERAL(kreg));        \
                                                                              \
        if (mreg == MISCREG_STATUS) {                                         \
            uint64_t mstatus = tc->readMiscRegNoEffect(MISCREG_STATUS);       \
            mstatus =                                                         \
                (mstatus & ~SSTATUS_REG_MASK) | (value & SSTATUS_REG_MASK);   \
            tc->setMiscRegNoEffect(MISCREG_STATUS, mstatus);                  \
        } else if (mreg == MISCREG_IP || mreg == MISCREG_IE) {                \
            tc->setMiscReg(mreg, value);                                      \
        } else {                                                              \
            tc->setMiscRegNoEffect(mreg, value);                              \
        }                                                                     \
    } while (0)

    FOREACH_CSR_GENERAL();

#undef APPLY_CSR_GENERAL_REG
}
} // namespace gem5
