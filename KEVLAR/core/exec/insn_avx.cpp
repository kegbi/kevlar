#include "core/exec/insn_emulator_internal.h"

static bool ReadBinaryVecArgs(uc_engine* Uc, const ZydisDecodedInstruction& Instr, ZydisDecodedOperand* Operands, uint64_t Rip,
                              int& OutBytes, YMM256& OutSrc1, YMM256& OutSrc2) {
    OutBytes = VecByteSize(Operands[0].reg.value);
    if (OutBytes == 0) return false;
    if (!ReadVec(Uc, Operands[1].reg.value, OutSrc1)) return false;
    if (!ReadVecOperand(Uc, Operands[2], Instr, Rip, OutSrc2, OutBytes)) return false;
    return true;
}

bool TryEmulateAvx(uc_engine* Uc, const ZydisDecodedInstruction& Instr, ZydisDecodedOperand* Operands, uint64_t Rip) {
    switch (Instr.mnemonic) {

    case ZYDIS_MNEMONIC_VMOVDQU:
    case ZYDIS_MNEMONIC_VMOVDQA:
    case ZYDIS_MNEMONIC_VMOVAPS:
    case ZYDIS_MNEMONIC_VMOVUPS: {
        if (Operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int Bytes = VecByteSize(Operands[0].reg.value);
            if (Bytes == 0) return false;
            YMM256 Src{};
            if (!ReadVecOperand(Uc, Operands[1], Instr, Rip, Src, Bytes)) return false;
            if (!WriteVec(Uc, Operands[0].reg.value, Src)) return false;
        } else if (Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            int Bytes = VecByteSize(Operands[1].reg.value);
            if (Bytes == 0) return false;
            YMM256 Src{};
            if (!ReadVec(Uc, Operands[1].reg.value, Src)) return false;
            uint64_t Addr = ComputeAddr(Uc, Operands[0], Instr, Rip);
            if (!InsnMemWrite(Uc, Addr, Src.B, (size_t)Bytes)) return false;
        } else return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPXOR: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) Dst.B[I] = Src1.B[I] ^ Src2.B[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPAND: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) Dst.B[I] = Src1.B[I] & Src2.B[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPOR: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) Dst.B[I] = Src1.B[I] | Src2.B[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPANDN: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) Dst.B[I] = (~Src1.B[I]) & Src2.B[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPCMPEQB: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) Dst.B[I] = (Src1.B[I] == Src2.B[I]) ? 0xFF : 0x00;
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPCMPEQW: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 2; I++)
            ((uint16_t*)Dst.B)[I] = (((uint16_t*)Src1.B)[I] == ((uint16_t*)Src2.B)[I]) ? 0xFFFF : 0;
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPCMPEQD: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 4; I++)
            ((uint32_t*)Dst.B)[I] = (((uint32_t*)Src1.B)[I] == ((uint32_t*)Src2.B)[I]) ? 0xFFFFFFFF : 0;
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPCMPGTB: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) Dst.B[I] = ((int8_t)Src1.B[I] > (int8_t)Src2.B[I]) ? 0xFF : 0;
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPCMPGTW: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 2; I++)
            ((uint16_t*)Dst.B)[I] = (((int16_t*)Src1.B)[I] > ((int16_t*)Src2.B)[I]) ? 0xFFFF : 0;
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPCMPGTD: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 4; I++)
            ((uint32_t*)Dst.B)[I] = (((int32_t*)Src1.B)[I] > ((int32_t*)Src2.B)[I]) ? 0xFFFFFFFF : 0;
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPMOVMSKB: {
        int Bytes = VecByteSize(Operands[1].reg.value);
        if (Bytes == 0) return false;
        YMM256 Src{};
        if (!ReadVec(Uc, Operands[1].reg.value, Src)) return false;
        uint32_t Mask = 0;
        for (int I = 0; I < Bytes; I++)
            if (Src.B[I] & 0x80) Mask |= (1u << I);
        int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
        if (!DstUc) return false;
        uint64_t Val = Mask;
        uc_reg_write(Uc, DstUc, &Val);
        break;
    }

    case ZYDIS_MNEMONIC_VPMINUB: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) Dst.B[I] = Src1.B[I] < Src2.B[I] ? Src1.B[I] : Src2.B[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPMAXUB: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) Dst.B[I] = Src1.B[I] > Src2.B[I] ? Src1.B[I] : Src2.B[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPALIGNR: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        uint8_t Imm = (uint8_t)Operands[3].imm.value.u;
        int Lanes = Bytes / 16;
        for (int H = 0; H < Lanes; H++) {
            uint8_t Concat[32];
            memcpy(Concat, Src2.B + H * 16, 16);
            memcpy(Concat + 16, Src1.B + H * 16, 16);
            memset(Dst.B + H * 16, 0, 16);
            if (Imm < 32) {
                int CopyLen = 32 - (int)Imm;
                if (CopyLen > 16) CopyLen = 16;
                memcpy(Dst.B + H * 16, Concat + Imm, (size_t)CopyLen);
            }
        }
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPSHUFB: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        int Lanes = Bytes / 16;
        for (int H = 0; H < Lanes; H++)
            for (int I = 0; I < 16; I++) {
                uint8_t Ctrl = Src2.B[H * 16 + I];
                Dst.B[H * 16 + I] = (Ctrl & 0x80) ? 0 : Src1.B[H * 16 + (Ctrl & 0x0F)];
            }
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPUNPCKLBW: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        int Lanes = Bytes / 16;
        for (int H = 0; H < Lanes; H++)
            for (int I = 0; I < 8; I++) {
                Dst.B[H * 16 + I * 2]     = Src1.B[H * 16 + I];
                Dst.B[H * 16 + I * 2 + 1] = Src2.B[H * 16 + I];
            }
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPUNPCKHBW: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        int Lanes = Bytes / 16;
        for (int H = 0; H < Lanes; H++)
            for (int I = 0; I < 8; I++) {
                Dst.B[H * 16 + I * 2]     = Src1.B[H * 16 + 8 + I];
                Dst.B[H * 16 + I * 2 + 1] = Src2.B[H * 16 + 8 + I];
            }
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPUNPCKLWD: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        int Lanes = Bytes / 16;
        for (int H = 0; H < Lanes; H++)
            for (int I = 0; I < 4; I++) {
                ((uint16_t*)Dst.B)[H * 8 + I * 2]     = ((uint16_t*)Src1.B)[H * 8 + I];
                ((uint16_t*)Dst.B)[H * 8 + I * 2 + 1] = ((uint16_t*)Src2.B)[H * 8 + I];
            }
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPUNPCKHWD: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        int Lanes = Bytes / 16;
        for (int H = 0; H < Lanes; H++)
            for (int I = 0; I < 4; I++) {
                ((uint16_t*)Dst.B)[H * 8 + I * 2]     = ((uint16_t*)Src1.B)[H * 8 + 4 + I];
                ((uint16_t*)Dst.B)[H * 8 + I * 2 + 1] = ((uint16_t*)Src2.B)[H * 8 + 4 + I];
            }
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPADDB: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) Dst.B[I] = Src1.B[I] + Src2.B[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPSUBB: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) Dst.B[I] = Src1.B[I] - Src2.B[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPADDUSB: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) {
            uint16_t Sum = (uint16_t)Src1.B[I] + (uint16_t)Src2.B[I];
            Dst.B[I] = Sum > 255 ? 255 : (uint8_t)Sum;
        }
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPSUBSB: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes; I++) {
            int16_t Diff = (int16_t)(int8_t)Src1.B[I] - (int16_t)(int8_t)Src2.B[I];
            Dst.B[I] = (uint8_t)(Diff < -128 ? -128 : (Diff > 127 ? 127 : Diff));
        }
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPADDW: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 2; I++)
            ((uint16_t*)Dst.B)[I] = ((uint16_t*)Src1.B)[I] + ((uint16_t*)Src2.B)[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPSUBW: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 2; I++)
            ((uint16_t*)Dst.B)[I] = ((uint16_t*)Src1.B)[I] - ((uint16_t*)Src2.B)[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPADDD: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 4; I++)
            ((uint32_t*)Dst.B)[I] = ((uint32_t*)Src1.B)[I] + ((uint32_t*)Src2.B)[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPSUBD: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 4; I++)
            ((uint32_t*)Dst.B)[I] = ((uint32_t*)Src1.B)[I] - ((uint32_t*)Src2.B)[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPADDQ: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 8; I++)
            ((uint64_t*)Dst.B)[I] = ((uint64_t*)Src1.B)[I] + ((uint64_t*)Src2.B)[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPSUBQ: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 8; I++)
            ((uint64_t*)Dst.B)[I] = ((uint64_t*)Src1.B)[I] - ((uint64_t*)Src2.B)[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPMULLD: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 4; I++)
            ((uint32_t*)Dst.B)[I] = ((uint32_t*)Src1.B)[I] * ((uint32_t*)Src2.B)[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPMULLW: {
        int Bytes = 0; YMM256 Src1{}, Src2{}, Dst{};
        if (!ReadBinaryVecArgs(Uc, Instr, Operands, Rip, Bytes, Src1, Src2)) return false;
        for (int I = 0; I < Bytes / 2; I++)
            ((uint16_t*)Dst.B)[I] = ((uint16_t*)Src1.B)[I] * ((uint16_t*)Src2.B)[I];
        if (!WriteVec(Uc, Operands[0].reg.value, Dst)) return false;
        break;
    }

    default:
        return false;
    }

    return true;
}
