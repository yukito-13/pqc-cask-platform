from .models import AssessmentRequest, AssessmentResponse, NodeAssessmentResult


def evaluate_infrastructure(req: AssessmentRequest) -> AssessmentResponse:
    total_weighted_r = 0.0
    total_criticality = 0
    hndl_count = 0
    total_agility = 0.0
    results = []

    for node in req.nodes:
        exposure = node.data_lifetime_years + node.migration_time_years
        t_risk = min(1.0, req.quantum_horizon_years / exposure)

        hndl_vuln = (exposure > req.quantum_horizon_years) and (node.crypto_score < 1.0)
        if hndl_vuln:
            hndl_count += 1

        r_score = (req.w1 * node.crypto_score + req.w2 * node.agility_score) * t_risk
        r_score = round(min(1.0, max(0.0, r_score)), 4)

        priority = round(node.criticality * (1.0 - r_score), 3)

        total_weighted_r += node.criticality * r_score
        total_criticality += node.criticality
        total_agility += node.agility_score

        results.append(
            NodeAssessmentResult(
                id=node.id,
                name=node.name,
                algorithm=node.algorithm,
                c_score=node.crypto_score,
                a_score=node.agility_score,
                t_risk=round(t_risk, 4),
                r_score=r_score,
                hndl_vulnerable=hndl_vuln,
                priority_score=priority,
                migrated=node.migrated,
            )
        )

    pqc_ri = (total_weighted_r / total_criticality * 100.0) if total_criticality > 0 else 0.0
    avg_agility = (total_agility / len(req.nodes) * 100.0) if req.nodes else 0.0

    results.sort(key=lambda x: x.priority_score, reverse=True)

    return AssessmentResponse(
        pqc_ri_percent=round(pqc_ri, 2),
        hndl_vulnerable_count=hndl_count,
        total_nodes=len(req.nodes),
        avg_agility=round(avg_agility, 1),
        node_results=results,
    )
