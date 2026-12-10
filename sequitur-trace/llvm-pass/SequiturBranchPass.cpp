// LLVM New Pass Manager plugin for branch-level tracing into sequitur-rs.
//
// Instruments every conditional branch and switch outgoing edge in a module:
// - Each branch site receives a slot in a per-module guard array (`__sequitur_guards`).
// - A module constructor (`@llvm.global_ctors`) calls `__sequitur_trace_init(start, stop)`
//   at startup so every branch site across all linked translation units receives a
//   globally unique u32 ID.
// - Conditional `br i1 %cond` computes `(guard << 1) | zext(cond)` (even = false, odd = true)
//   and calls `__sequitur_trace_branch(id)` immediately before the branch.
// - Each `switch` outgoing edge (with critical edges split when needed) computes
//   `(guard << 1)` and calls `__sequitur_trace_branch(id)`.

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

using namespace llvm;

namespace {

bool shouldSkipFunction(const Function &F) {
  if (F.isDeclaration() || F.isIntrinsic()) {
    return true;
  }
  StringRef Name = F.getName();
  if (Name.starts_with("__sequitur_") || Name.starts_with("sequitur_trace_") ||
      Name.starts_with("__wrap_LLVMFuzzer") || Name.starts_with("__asan_") ||
      Name.starts_with("asan.") || Name.starts_with("__sancov_") ||
      Name.starts_with("sancov.") || Name.starts_with("__sanitizer_") ||
      Name.starts_with("__ubsan_") || Name.starts_with("llvm.")) {
    return true;
  }
  return false;
}

struct SequiturBranchPass : public PassInfoMixin<SequiturBranchPass> {
  static bool isRequired() { return true; }

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    LLVMContext &Ctx = M.getContext();
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    PointerType *PtrTy = PointerType::getUnqual(Ctx);

    FunctionCallee TraceBranchFn = M.getOrInsertFunction(
        "__sequitur_trace_branch", FunctionType::get(VoidTy, {Int32Ty}, false));
    FunctionCallee TraceInitFn = M.getOrInsertFunction(
        "__sequitur_trace_init",
        FunctionType::get(VoidTy, {PtrTy, PtrTy}, false));

    // Phase 1: Collect all conditional branches and switch instructions
    // before modifying any basic blocks or CFG edges.
    SmallVector<BranchInst *, 128> CondBranches;
    SmallVector<SwitchInst *, 32> Switches;

    for (Function &F : M) {
      if (shouldSkipFunction(F)) {
        continue;
      }
      for (BasicBlock &BB : F) {
        Instruction *Term = BB.getTerminator();
        if (!Term) {
          continue;
        }
        if (auto *BI = dyn_cast<BranchInst>(Term)) {
          if (BI->isConditional()) {
            CondBranches.push_back(BI);
          }
        } else if (auto *SI = dyn_cast<SwitchInst>(Term)) {
          if (SI->getNumSuccessors() > 0) {
            Switches.push_back(SI);
          }
        }
      }
    }

    // Phase 2: Resolve switch target insertion points (splitting critical edges
    // when a switch target has multiple predecessors).
    SmallVector<Instruction *, 64> SwitchInsertPts;
    for (SwitchInst *SI : Switches) {
      BasicBlock *ParentBB = SI->getParent();
      SmallPtrSet<BasicBlock *, 16> HandledSinglePred;

      unsigned NumSuccs = SI->getNumSuccessors();
      for (unsigned i = 0; i < NumSuccs; ++i) {
        BasicBlock *Succ = SI->getSuccessor(i);
        if (Succ->isEHPad()) {
          continue;
        }
        if (Succ->getSinglePredecessor() == ParentBB) {
          if (HandledSinglePred.insert(Succ).second) {
            SwitchInsertPts.push_back(&*Succ->getFirstInsertionPt());
          }
        } else {
          CriticalEdgeSplittingOptions Opts;
          BasicBlock *SplitBB = SplitCriticalEdge(SI, i, Opts);
          if (SplitBB != nullptr) {
            SwitchInsertPts.push_back(&*SplitBB->getFirstInsertionPt());
          }
        }
      }
    }

    uint64_t TotalGuards = CondBranches.size() + SwitchInsertPts.size();
    if (TotalGuards == 0) {
      return PreservedAnalyses::all();
    }

    // Phase 3: Create per-module guard array initialized at startup by
    // __sequitur_trace_init(start, stop).
    ArrayType *GuardArrayTy = ArrayType::get(Int32Ty, TotalGuards);
    auto *GuardArray = new GlobalVariable(
        M, GuardArrayTy, /*isConstant=*/false, GlobalValue::PrivateLinkage,
        ConstantAggregateZero::get(GuardArrayTy), "__sequitur_guards");

    Value *Zero = ConstantInt::get(Int32Ty, 0);
    Value *One = ConstantInt::get(Int32Ty, 1);

    uint64_t GuardIdx = 0;

    // Instrument conditional branches: id = (guard << 1) | zext(cond).
    for (BranchInst *BI : CondBranches) {
      IRBuilder<> Builder(BI);
      Value *IdxVal = ConstantInt::get(Int32Ty, GuardIdx++);
      Value *GuardPtr = Builder.CreateInBoundsGEP(
          GuardArrayTy, GuardArray, {Zero, IdxVal}, "seq.guard.ptr");
      Value *GuardId = Builder.CreateLoad(Int32Ty, GuardPtr, "seq.guard.id");
      Value *Shifted = Builder.CreateShl(GuardId, One, "seq.guard.shl");
      Value *CondExt =
          Builder.CreateZExt(BI->getCondition(), Int32Ty, "seq.cond.ext");
      Value *BranchId = Builder.CreateOr(Shifted, CondExt, "seq.branch.id");
      Builder.CreateCall(TraceBranchFn, {BranchId});
    }

    // Instrument switch edges: id = (guard << 1).
    for (Instruction *InsertPt : SwitchInsertPts) {
      IRBuilder<> Builder(InsertPt);
      Value *IdxVal = ConstantInt::get(Int32Ty, GuardIdx++);
      Value *GuardPtr = Builder.CreateInBoundsGEP(
          GuardArrayTy, GuardArray, {Zero, IdxVal}, "seq.sw.guard.ptr");
      Value *GuardId = Builder.CreateLoad(Int32Ty, GuardPtr, "seq.sw.guard.id");
      Value *BranchId = Builder.CreateShl(GuardId, One, "seq.sw.branch.id");
      Builder.CreateCall(TraceBranchFn, {BranchId});
    }

    // Phase 4: Emit module constructor calling __sequitur_trace_init(start, stop).
    FunctionType *CtorTy = FunctionType::get(VoidTy, false);
    Function *CtorFn = Function::Create(CtorTy, GlobalValue::InternalLinkage,
                                        "__sequitur_module_ctor", &M);
    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "entry", CtorFn);
    IRBuilder<> CtorBuilder(EntryBB);

    Value *StartPtr = CtorBuilder.CreateInBoundsGEP(
        GuardArrayTy, GuardArray, {Zero, Zero}, "seq.guards.start");
    Value *StopPtr = CtorBuilder.CreateInBoundsGEP(
        GuardArrayTy, GuardArray, {Zero, ConstantInt::get(Int32Ty, TotalGuards)},
        "seq.guards.stop");
    CtorBuilder.CreateCall(TraceInitFn, {StartPtr, StopPtr});
    CtorBuilder.CreateRetVoid();

    appendToGlobalCtors(M, CtorFn, /*Priority=*/2);

    return PreservedAnalyses::none();
  }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "SequiturBranchPass", LLVM_VERSION_STRING,
          [](PassBuilder &PB) {
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel
#if LLVM_VERSION_MAJOR >= 20
                   ,
                   ThinOrFullLTOPhase
#endif
                ) { MPM.addPass(SequiturBranchPass()); });

            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                  if (Name == "sequitur-branch") {
                    MPM.addPass(SequiturBranchPass());
                    return true;
                  }
                  return false;
                });
          }};
}
