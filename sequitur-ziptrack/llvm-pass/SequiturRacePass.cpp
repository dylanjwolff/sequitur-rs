// LLVM New Pass Manager plugin for thread-safe memory & atomic tracing into
// sequitur-ziptrack.
//
// Instruments:
// - Non-atomic LoadInst / StoreInst (skipping provably non-escaping stack
//   allocas and loads from constant globals) -> `__ziptrack_read(addr)` and
//   `__ziptrack_write(addr)`.
// - Atomic loads/stores/RMW/cmpxchg with Release/AcqRel/SeqCst ordering ->
//   `__ziptrack_atomic_rel(addr)` BEFORE the atomic instruction, and with
//   Acquire/AcqRel/SeqCst ordering -> `__ziptrack_atomic_acq(addr)` AFTER the
//   atomic instruction (guaranteeing `rel <_tr acq` in the serialized trace).
// - Memory intrinsics (`llvm.memcpy`, `llvm.memmove`, `llvm.memset`) on
//   escaping/non-constant pointers -> base-address read/write hooks.

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"

using namespace llvm;

namespace {

bool shouldSkipFunction(const Function &F) {
  if (F.isDeclaration() || F.isIntrinsic()) {
    return true;
  }
  StringRef Name = F.getName();
  if (Name.starts_with("__ziptrack_") || Name.starts_with("ziptrack_") ||
      Name.starts_with("__sequitur_") || Name.starts_with("sequitur_") ||
      Name.starts_with("__wrap_") || Name.starts_with("__real_") ||
      Name.starts_with("__asan_") || Name.starts_with("asan.") ||
      Name.starts_with("__sancov_") || Name.starts_with("sancov.") ||
      Name.starts_with("__sanitizer_") || Name.starts_with("__ubsan_") ||
      Name.starts_with("llvm.")) {
    return true;
  }
  return false;
}

/// Conservative intra-procedural escape check for a stack `AllocaInst`.
/// Returns `true` ONLY when every transitive use of the alloca stays strictly
/// inside the current function (only loads, stores as destination pointer,
/// GEPs, bitcasts, comparisons, or lifetime intrinsics). If the address can
/// escape (passed to any call, stored as a value, ptrtoint, returned, etc.),
/// returns `false` so all accesses to it are traced.
bool isProvablyNonEscapingAlloca(const AllocaInst *AI) {
  SmallVector<const Value *, 16> Worklist;
  SmallPtrSet<const Value *, 32> Visited;
  Worklist.push_back(AI);
  Visited.insert(AI);

  while (!Worklist.empty()) {
    const Value *V = Worklist.pop_back_val();
    for (const Use &U : V->uses()) {
      const User *Usr = U.getUser();
      if (isa<LoadInst>(Usr)) {
        continue;
      }
      if (isa<StoreInst>(Usr)) {
        // Storing *into* the alloca is local; storing the *address* escapes!
        if (U.getOperandNo() == StoreInst::getPointerOperandIndex()) {
          continue;
        }
        return false;
      }
      if (isa<GetElementPtrInst>(Usr) || isa<BitCastInst>(Usr) ||
          isa<AddrSpaceCastInst>(Usr)) {
        if (Visited.insert(Usr).second) {
          Worklist.push_back(Usr);
        }
        continue;
      }
      if (isa<ICmpInst>(Usr)) {
        continue;
      }
      if (const auto *II = dyn_cast<IntrinsicInst>(Usr)) {
        if (II->isLifetimeStartOrEnd() || isa<DbgInfoIntrinsic>(II)) {
          continue;
        }
      }
      // Any call, phi, select, ptrtoint, return, etc. conservatively escapes.
      return false;
    }
  }
  return true;
}

bool isThreadPrivateOrConstRead(const Value *Ptr, bool IsWrite,
                                SmallPtrSetImpl<const AllocaInst *> &LocalCache,
                                SmallPtrSetImpl<const AllocaInst *> &EscCache) {
  const Value *Base = getUnderlyingObject(Ptr);
  if (const auto *AI = dyn_cast<AllocaInst>(Base)) {
    if (LocalCache.count(AI)) {
      return true;
    }
    if (EscCache.count(AI)) {
      return false;
    }
    if (isProvablyNonEscapingAlloca(AI)) {
      LocalCache.insert(AI);
      return true;
    }
    EscCache.insert(AI);
    return false;
  }
  if (!IsWrite) {
    if (const auto *GV = dyn_cast<GlobalVariable>(Base)) {
      if (GV->isConstant()) {
        return true;
      }
    }
  }
  return false;
}

bool hasRelease(AtomicOrdering Ord) {
  return Ord == AtomicOrdering::Release ||
         Ord == AtomicOrdering::AcquireRelease ||
         Ord == AtomicOrdering::SequentiallyConsistent;
}

bool hasAcquire(AtomicOrdering Ord) {
  return Ord == AtomicOrdering::Acquire ||
         Ord == AtomicOrdering::AcquireRelease ||
         Ord == AtomicOrdering::SequentiallyConsistent;
}

struct SequiturRacePass : public PassInfoMixin<SequiturRacePass> {
  static bool isRequired() { return true; }

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    LLVMContext &Ctx = M.getContext();
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int64Ty = Type::getInt64Ty(Ctx);

    FunctionCallee ReadFn = M.getOrInsertFunction(
        "__ziptrack_read", FunctionType::get(VoidTy, {Int64Ty}, false));
    FunctionCallee WriteFn = M.getOrInsertFunction(
        "__ziptrack_write", FunctionType::get(VoidTy, {Int64Ty}, false));
    FunctionCallee AtomicAcqFn = M.getOrInsertFunction(
        "__ziptrack_atomic_acq", FunctionType::get(VoidTy, {Int64Ty}, false));
    FunctionCallee AtomicRelFn = M.getOrInsertFunction(
        "__ziptrack_atomic_rel", FunctionType::get(VoidTy, {Int64Ty}, false));

    bool Modified = false;

    for (Function &F : M) {
      if (shouldSkipFunction(F)) {
        continue;
      }

      SmallPtrSet<const AllocaInst *, 32> LocalAllocas;
      SmallPtrSet<const AllocaInst *, 32> EscapingAllocas;

      SmallVector<Instruction *, 128> ToInstrument;
      for (BasicBlock &BB : F) {
        for (Instruction &I : BB) {
          if (isa<LoadInst>(I) || isa<StoreInst>(I) || isa<AtomicRMWInst>(I) ||
              isa<AtomicCmpXchgInst>(I) || isa<MemIntrinsic>(I)) {
            ToInstrument.push_back(&I);
          }
        }
      }

      for (Instruction *I : ToInstrument) {
        if (auto *LI = dyn_cast<LoadInst>(I)) {
          Value *Ptr = LI->getPointerOperand();
          if (LI->isAtomic()) {
            AtomicOrdering Ord = LI->getOrdering();
            if (hasAcquire(Ord)) {
              if (Instruction *Next = LI->getNextNode()) {
                IRBuilder<> B(Next);
                Value *Addr = B.CreatePtrToInt(Ptr, Int64Ty);
                B.CreateCall(AtomicAcqFn, {Addr});
                Modified = true;
              }
            }
          } else if (!isThreadPrivateOrConstRead(Ptr, false, LocalAllocas,
                                                 EscapingAllocas)) {
            IRBuilder<> B(LI);
            Value *Addr = B.CreatePtrToInt(Ptr, Int64Ty);
            B.CreateCall(ReadFn, {Addr});
            Modified = true;
          }
        } else if (auto *SI = dyn_cast<StoreInst>(I)) {
          Value *Ptr = SI->getPointerOperand();
          if (SI->isAtomic()) {
            AtomicOrdering Ord = SI->getOrdering();
            if (hasRelease(Ord)) {
              IRBuilder<> B(SI);
              Value *Addr = B.CreatePtrToInt(Ptr, Int64Ty);
              B.CreateCall(AtomicRelFn, {Addr});
              Modified = true;
            }
          } else if (!isThreadPrivateOrConstRead(Ptr, true, LocalAllocas,
                                                 EscapingAllocas)) {
            IRBuilder<> B(SI);
            Value *Addr = B.CreatePtrToInt(Ptr, Int64Ty);
            B.CreateCall(WriteFn, {Addr});
            Modified = true;
          }
        } else if (auto *RMW = dyn_cast<AtomicRMWInst>(I)) {
          Value *Ptr = RMW->getPointerOperand();
          AtomicOrdering Ord = RMW->getOrdering();
          if (hasRelease(Ord)) {
            IRBuilder<> B(RMW);
            Value *Addr = B.CreatePtrToInt(Ptr, Int64Ty);
            B.CreateCall(AtomicRelFn, {Addr});
            Modified = true;
          }
          if (hasAcquire(Ord)) {
            if (Instruction *Next = RMW->getNextNode()) {
              IRBuilder<> B(Next);
              Value *Addr = B.CreatePtrToInt(Ptr, Int64Ty);
              B.CreateCall(AtomicAcqFn, {Addr});
              Modified = true;
            }
          }
        } else if (auto *CX = dyn_cast<AtomicCmpXchgInst>(I)) {
          Value *Ptr = CX->getPointerOperand();
          AtomicOrdering Ord = CX->getSuccessOrdering();
          if (hasRelease(Ord)) {
            IRBuilder<> B(CX);
            Value *Addr = B.CreatePtrToInt(Ptr, Int64Ty);
            B.CreateCall(AtomicRelFn, {Addr});
            Modified = true;
          }
          if (hasAcquire(Ord)) {
            if (Instruction *Next = CX->getNextNode()) {
              IRBuilder<> B(Next);
              Value *Addr = B.CreatePtrToInt(Ptr, Int64Ty);
              B.CreateCall(AtomicAcqFn, {Addr});
              Modified = true;
            }
          }
        } else if (auto *MI = dyn_cast<MemIntrinsic>(I)) {
          IRBuilder<> B(MI);
          if (auto *MTI = dyn_cast<MemTransferInst>(MI)) {
            Value *Src = MTI->getRawSource();
            if (!isThreadPrivateOrConstRead(Src, false, LocalAllocas,
                                            EscapingAllocas)) {
              Value *Addr = B.CreatePtrToInt(Src, Int64Ty);
              B.CreateCall(ReadFn, {Addr});
              Modified = true;
            }
          }
          Value *Dst = MI->getRawDest();
          if (!isThreadPrivateOrConstRead(Dst, true, LocalAllocas,
                                          EscapingAllocas)) {
            Value *Addr = B.CreatePtrToInt(Dst, Int64Ty);
            B.CreateCall(WriteFn, {Addr});
            Modified = true;
          }
        }
      }
    }

    return Modified ? PreservedAnalyses::none() : PreservedAnalyses::all();
  }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "SequiturRacePass", LLVM_VERSION_STRING,
          [](PassBuilder &PB) {
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel
#if LLVM_VERSION_MAJOR >= 20
                   ,
                   ThinOrFullLTOPhase
#endif
                ) { MPM.addPass(SequiturRacePass()); });

            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                  if (Name == "sequitur-race") {
                    MPM.addPass(SequiturRacePass());
                    return true;
                  }
                  return false;
                });
          }};
}
