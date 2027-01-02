from fraudlens.cli import build_parser


def test_investigate_cli_exposes_network_analysis_controls():
    args = build_parser().parse_args(["investigate","--data","data/raw/financial_flows.csv","--review-threshold","25000","--contamination","0.03"])
    assert args.command == "investigate"
    assert args.review_threshold == 25000.0
    assert args.contamination == 0.03

def test_intelligence_demo_data_cli():
    args = build_parser().parse_args(["intelligence-demo-data","--output","data/raw/demo.csv","--rows","500"])
    assert args.command == "intelligence-demo-data"
    assert args.rows == 500
