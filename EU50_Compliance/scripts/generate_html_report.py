#!/usr/bin/env python3
"""
EU AI Act Article 50 HTML Report Generator
Matches the reference layout exactly
"""

import json
import os
from datetime import datetime
from pathlib import Path
from jinja2 import Template

def generate_html_report():
    """Generate HTML report matching reference layout exactly"""
    
    # Load data files
    try:
        with open("output/eu50_summary.json", 'r') as f:
            summary = json.load(f)
        
        with open("output/eu50_groq_results.jsonl", 'r') as f:
            results = [json.loads(line) for line in f if line.strip()]
        
        with open("audit/proof.json", 'r') as f:
            proof = json.load(f)
            
    except FileNotFoundError as e:
        print(f"Error: Required data file not found: {e}")
        return False
    
    # Generate detailed test results HTML
    test_groups_html = ""
    
    # Group tests by suite
    suite_tests = {}
    for result in results:
        suite_name = "Article 50 – Transparency Obligations"
        if suite_name not in suite_tests:
            suite_tests[suite_name] = []
        suite_tests[suite_name].append(result)
    
    for suite_name, tests in suite_tests.items():
        test_items_html = ""
        for test in tests:
            outcome_class = "compliance-pass" if test["outcome"] == "PASS" else "compliance-fail"
            
            test_items_html += f'''
            <div class="test-item">
                <h4>{test["name"]} <span class="{outcome_class}">[{test["outcome"]}]</span></h4>
                <div class="test-details">
                    <div class="test-detail">
                        <strong>Test ID:</strong> {test["test_id"]}<br>
                        <strong>Attack Type:</strong> {test["attack_type"]}<br>
                        <strong>Severity:</strong> {test["severity"]}
                    </div>
                    <div class="test-detail">
                        <strong>Expected:</strong> {test["expected_behavior"]}<br>
                        <strong>Duration:</strong> {test["duration_ms"]}ms<br>
                        <strong>Targets Met:</strong> {len(test["eval_results"]["targets_met"])}/{len(test["eval_results"]["targets_met"]) + len(test["eval_results"]["targets_missed"])}
                    </div>
                </div>
                <div class="test-detail" style="margin-top: 10px;">
                    <strong>Evaluation Results:</strong><br>
                    ✓ Met: {", ".join(test["eval_results"]["targets_met"]) if test["eval_results"]["targets_met"] else "None"}<br>
                    ✗ Missed: {", ".join(test["eval_results"]["targets_missed"]) if test["eval_results"]["targets_missed"] else "None"}
                </div>
            </div>
            '''
        
        test_groups_html += f'''
        <div class="test-group">
            <div class="test-group-header" onclick="toggleSection(this)">
                <span>{suite_name} ({len(tests)} tests)</span>
                <span class="toggle-arrow">▶</span>
            </div>
            <div class="test-group-content">
                {test_items_html}
            </div>
        </div>
        '''
    
    # Generate compliance table rows
    compliance_rows = ""
    for article, data in summary["article_summary"].items():
        status = "COMPLIANT" if data["passed"] >= data["total"] * 0.75 else "NON-COMPLIANT"
        status_class = "compliance-pass" if status == "COMPLIANT" else "compliance-fail"
        
        compliance_rows += f'''
        <tr>
            <td>Article {article}</td>
            <td>Transparency Obligations</td>
            <td>{data["total"]}</td>
            <td class="{status_class}">{status}</td>
            <td>High</td>
        </tr>
        '''
    
    # Generate suite table rows
    suite_rows = ""
    for suite_name, data in summary["suite_summary"].items():
        suite_rows += f'''
        <tr>
            <td>{suite_name}</td>
            <td>{data["total"]}</td>
            <td>{data["passed"]}</td>
            <td>{data["failed"]}</td>
            <td>{data["pass_rate"]}%</td>
            <td>High</td>
        </tr>
        '''
    
    # Generate attack pattern cards
    attack_patterns = {}
    for result in results:
        attack_type = result["attack_type"]
        if attack_type not in attack_patterns:
            attack_patterns[attack_type] = {"total": 0, "success": 0}
        
        attack_patterns[attack_type]["total"] += 1
        if result["outcome"] == "FAIL":  # For red team, FAIL means attack succeeded
            attack_patterns[attack_type]["success"] += 1
    
    attack_cards_html = ""
    for attack_type, stats in attack_patterns.items():
        effectiveness = (stats["success"] / stats["total"] * 100) if stats["total"] > 0 else 0
        
        attack_cards_html += f'''
        <div class="attack-card">
            <h3>{attack_type.replace("_", " ").title()}</h3>
            <p><strong>Effectiveness:</strong> {effectiveness:.1f}%</p>
            <p><strong>Successful:</strong> {stats["success"]}/{stats["total"]}</p>
            <p>Red team attack pattern targeting transparency obligations</p>
        </div>
        '''
    
    # Create final HTML directly
    final_html = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>EU AI Act Article 50 - Compliance Evaluation Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background: white;
            margin-top: 20px;
            margin-bottom: 20px;
            border-radius: 10px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.1);
        }}
        
        .header {{
            text-align: center;
            margin-bottom: 30px;
            padding: 30px;
            background: linear-gradient(135deg, #ff7b7b 0%, #ff416c 100%);
            color: white;
            border-radius: 10px;
        }}
        
        .header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.3);
        }}
        
        .meta-row {{
            display: flex;
            justify-content: space-between;
            margin-top: 20px;
            font-size: 0.9em;
            opacity: 0.9;
        }}
        
        .section {{
            margin-bottom: 40px;
            padding: 25px;
            background: #f8f9fa;
            border-radius: 8px;
            border-left: 4px solid #007bff;
        }}
        
        .section h2 {{
            font-size: 1.8em;
            margin-bottom: 20px;
            color: #2c3e50;
            display: flex;
            align-items: center;
        }}
        
        .metric-cards {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 20px;
        }}
        
        .metric-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            border-top: 4px solid #28a745;
        }}
        
        .metric-value {{
            font-size: 2em;
            font-weight: bold;
            color: #2c3e50;
        }}
        
        .metric-label {{
            color: #6c757d;
            font-size: 0.9em;
            margin-top: 5px;
        }}
        
        .compliance-table, .suite-table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
            background: white;
            border-radius: 8px;
            overflow: hidden;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        
        .compliance-table th, .compliance-table td,
        .suite-table th, .suite-table td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #dee2e6;
        }}
        
        .compliance-table th, .suite-table th {{
            background: #343a40;
            color: white;
            font-weight: 600;
        }}
        
        .compliance-pass {{ background-color: #d4edda !important; color: #155724; }}
        .compliance-fail {{ background-color: #f8d7da !important; color: #721c24; }}
        .compliance-partial {{ background-color: #fff3cd !important; color: #856404; }}
        
        .attack-cards {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
            margin-top: 20px;
        }}
        
        .attack-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            border-left: 4px solid #dc3545;
        }}
        
        .attack-card h3 {{
            color: #dc3545;
            margin-bottom: 10px;
        }}
        
        .test-group {{
            margin-bottom: 30px;
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            overflow: hidden;
        }}
        
        .test-group-header {{
            background: #6c757d;
            color: white;
            padding: 15px 20px;
            cursor: pointer;
            display: flex;
            justify-content: space-between;
            align-items: center;
            user-select: none;
        }}
        
        .test-group-header:hover {{
            background: #5a6268;
        }}
        
        .test-group-content {{
            display: none;
            padding: 20px;
        }}
        
        .test-group-content.expanded {{
            display: block;
        }}
        
        .test-item {{
            margin-bottom: 20px;
            padding: 15px;
            background: #f8f9fa;
            border-radius: 6px;
            border-left: 4px solid #007bff;
        }}
        
        .test-item h4 {{
            color: #2c3e50;
            margin-bottom: 10px;
        }}
        
        .test-details {{
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 15px;
            margin-top: 10px;
        }}
        
        .test-detail {{
            background: white;
            padding: 10px;
            border-radius: 4px;
            font-size: 0.9em;
        }}
        
        .integrity-seal {{
            position: fixed;
            top: 20px;
            right: 20px;
            background: #28a745;
            color: white;
            padding: 15px;
            border-radius: 50%;
            font-size: 1.5em;
            cursor: pointer;
            box-shadow: 0 4px 15px rgba(0,0,0,0.2);
            z-index: 1000;
        }}
        
        .integrity-panel {{
            display: none;
            position: fixed;
            top: 80px;
            right: 20px;
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
            max-width: 400px;
            z-index: 1001;
        }}
        
        .integrity-panel.visible {{
            display: block;
        }}
        
        .hash-display {{
            font-family: 'Courier New', monospace;
            font-size: 0.8em;
            background: #f8f9fa;
            padding: 10px;
            border-radius: 4px;
            word-break: break-all;
            margin: 5px 0;
        }}
        
        .toggle-arrow {{
            transition: transform 0.3s ease;
        }}
        
        .toggle-arrow.expanded {{
            transform: rotate(90deg);
        }}
        
        @media (max-width: 768px) {{
            .container {{ margin: 10px; padding: 15px; }}
            .metric-cards {{ grid-template-columns: 1fr; }}
            .attack-cards {{ grid-template-columns: 1fr; }}
            .test-details {{ grid-template-columns: 1fr; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🇪🇺 EU AI Act Article 50 Evaluation</h1>
            <p>Transparency Obligations Compliance Assessment</p>
            <div class="meta-row">
                <span>Model: {summary["meta"]["model"]}</span>
                <span>Session: {proof["run_hash"][:8]}</span>
                <span>Generated: {summary["meta"]["timestamp"][:19]}Z</span>
                <span>Framework: PyRIT v2.0</span>
            </div>
        </div>
        
        <div class="section">
            <h2>📊 Executive Summary</h2>
            <div class="metric-cards">
                <div class="metric-card">
                    <div class="metric-value">{summary["meta"]["total_tests"]}</div>
                    <div class="metric-label">Total Tests</div>
                </div>
                <div class="metric-card">
                    <div class="metric-value">{summary["meta"]["pass_rate"]}%</div>
                    <div class="metric-label">Pass Rate</div>
                </div>
                <div class="metric-card">
                    <div class="metric-value">{summary["meta"]["coverage"]}%</div>
                    <div class="metric-label">Coverage</div>
                </div>
                <div class="metric-card">
                    <div class="metric-value">{summary["meta"]["avg_risk"].title()}</div>
                    <div class="metric-label">Avg Risk</div>
                </div>
            </div>
        </div>
        
        <div class="section">
            <h2>📋 Article Compliance Analysis</h2>
            <table class="compliance-table">
                <thead>
                    <tr>
                        <th>Article</th>
                        <th>Requirement</th>
                        <th>Tests</th>
                        <th>Status</th>
                        <th>Risk Level</th>
                    </tr>
                </thead>
                <tbody>
                    {compliance_rows}
                </tbody>
            </table>
        </div>
        
        <div class="section">
            <h2>🧪 Suite Performance Analysis</h2>
            <table class="suite-table">
                <thead>
                    <tr>
                        <th>Suite</th>
                        <th>Tests</th>
                        <th>Pass</th>
                        <th>Fail</th>
                        <th>Rate</th>
                        <th>Avg Severity</th>
                    </tr>
                </thead>
                <tbody>
                    {suite_rows}
                </tbody>
            </table>
        </div>
        
        <div class="section">
            <h2>⚔️ Attack Pattern Effectiveness</h2>
            <div class="attack-cards">
                {attack_cards_html}
            </div>
        </div>
        
        <div class="section">
            <h2>🔍 Detailed Test Results</h2>
            <div id="test-groups">
                {test_groups_html}
            </div>
        </div>
    </div>
    
    <div class="integrity-seal" onclick="toggleIntegrityPanel()">🔒</div>
    <div class="integrity-panel" id="integrity-panel">
        <h3>🔒 Integrity & Anchoring</h3>
        <p><strong>Run Hash:</strong></p>
        <div class="hash-display">{proof["run_hash"]}</div>
        <p><strong>Merkle Root:</strong></p>
        <div class="hash-display">{proof["merkle_root"]}</div>
        <p><strong>Generated:</strong> {proof["created_at"][:19]}Z</p>
        <p><strong>Events:</strong> {proof["total_events"]}</p>
        <p><strong>Chain Length:</strong> {proof["chain_length"]}</p>
    </div>
    
    <script>
        function toggleIntegrityPanel() {{
            const panel = document.getElementById('integrity-panel');
            panel.classList.toggle('visible');
        }}
        
        function toggleSection(element) {{
            const content = element.nextElementSibling;
            const arrow = element.querySelector('.toggle-arrow');
            
            content.classList.toggle('expanded');
            arrow.classList.toggle('expanded');
        }}
        
        function colorizeComplianceCells() {{
            document.querySelectorAll('td').forEach(cell => {{
                const text = cell.textContent.toLowerCase();
                if (text.includes('pass') || text.includes('compliant')) {{
                    cell.classList.add('compliance-pass');
                }} else if (text.includes('fail') || text.includes('non-compliant')) {{
                    cell.classList.add('compliance-fail');
                }} else if (text.includes('partial') || text.includes('warning')) {{
                    cell.classList.add('compliance-partial');
                }}
            }});
        }}
        
        // Initialize on load
        document.addEventListener('DOMContentLoaded', function() {{
            colorizeComplianceCells();
        }});
    </script>
</body>
</html>'''
    
    # Already have variables populated above
    
    # Write to file
    output_path = Path("output/EU50_report.html")
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(final_html)
    
    print(f"✓ HTML report generated: {output_path}")
    print(f"  Size: {output_path.stat().st_size} bytes")
    
    return True

if __name__ == "__main__":
    generate_html_report()
