------------------------------ MODULE Shutdown ------------------------------
(* Sinais no `full` (wait_for_shutdown_signal + cmd_full_pipeline). O tokio deixa o handler
   instalado para sempre: um sinal que chega sem ninguém escutando é engolido. *)
EXTENDS Naturals
CONSTANTS MaxSignals,
          TermWhilePrompting,   \* SIGTERM vale mesmo depois do primeiro Ctrl+C
          StopAfterShutdown,    \* fases seguintes não começam depois do desligamento
          ForceExit             \* um sinal depois do desligamento encerra na hora
VARIABLES hs, phase, n, termSent, extra, exited, lateStart
vars == <<hs, phase, n, termSent, extra, exited, lateStart>>

Init == /\ hs = "wait" /\ phase = 1 /\ n = 0 /\ termSent = FALSE
        /\ extra = FALSE /\ exited = FALSE /\ lateStart = FALSE
Count == ~exited /\ n < MaxSignals /\ n' = n + 1
Int == /\ Count
       /\ hs' = (CASE hs = "wait" -> "prompt" [] hs = "prompt" -> "fired" [] OTHER -> hs)
       /\ extra' = (extra \/ hs = "fired")
       /\ exited' = (ForceExit /\ hs = "fired")
       /\ UNCHANGED <<phase, termSent, lateStart>>
Term == /\ Count
        /\ hs' = (IF hs = "wait" \/ (hs = "prompt" /\ TermWhilePrompting) THEN "fired" ELSE hs)
        /\ extra' = (extra \/ hs = "fired")
        /\ exited' = (ForceExit /\ hs = "fired")
        /\ termSent' = TRUE /\ UNCHANGED <<phase, lateStart>>
\* Sem fairness: uma fase pode demorar horas (matching de CVE).
Advance == /\ ~exited
           /\ IF phase = 3 \/ (StopAfterShutdown /\ hs = "fired")
              THEN exited' = TRUE /\ UNCHANGED <<phase, lateStart>>
              ELSE phase' = phase + 1 /\ lateStart' = (lateStart \/ hs = "fired") /\ exited' = FALSE
           /\ UNCHANGED <<hs, n, termSent, extra>>
Next == Int \/ Term \/ Advance \/ (exited /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

TermHonoured   == termSent => hs = "fired"
NoLatePhase    == ~lateStart
ExtraForcesExit == extra => exited
=============================================================================
