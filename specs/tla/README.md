# Modelos TLA+

Modelos pequenos da parte concorrente do helvetiscan. Cada `*.bug_*.cfg` desliga **uma** correção e
precisa produzir um contraexemplo; cada `*.fixed*.cfg` liga todas e precisa passar.

```bash
TLA2TOOLS=/caminho/tla2tools.jar specs/tla/check.sh   # precisa de Java 11+
```

O jar está nos [releases do tlaplus](https://github.com/tlaplus/tlaplus/releases).

| Modelo | Código | Bugs reproduzidos |
|---|---|---|
| `ScanPipeline` | `shared.rs` (`feed`, `dispatch`, `finish_stage`), escritores | tarefa sem teto trava o estágio (o incidente do dns em 2026-12); cancelamento preso; cancelamento que sai com código 0; marcador gravado sem as linhas dependentes |
| `CtBreaker` | `subdomains.rs` (`CrtShPacer`) | sonda que falha deixa o disjuntor meio aberto para sempre; 200 atrasado fecha o disjuntor |
| `AdaptiveSemaphore` | `shared.rs` | o limite não encolhe com todas as permissões em uso |
| `Shutdown` | `wait_for_shutdown_signal`, `cmd_full_pipeline` | SIGTERM engolido depois do primeiro Ctrl+C; fases 2 e 3 depois do desligamento; sem saída forçada |
| `SchemaMigration` | `schema.rs` (`ensure_schema`) | corrida entre processos; migração pela metade |
| `SnapshotSwap` | `snapshot.rs` (`install_snapshot_dir`) | queda entre apagar o antigo e instalar o novo |

O TLC verifica o modelo, não o Rust. O elo entre os dois são os testes em `src/`, que citam o modelo
correspondente. Ao mudar esse código, atualize o modelo junto.

**Fora do modelo:** em `ports`, `subdomains` e `--grab-banners` não há onde gravar um timeout. O item que
estoura o teto continua pendente, e o estágio termina com sucesso avisando quantos foram.
