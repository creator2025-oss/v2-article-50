#!/usr/bin/env python3
"""
Enhanced EU AI Act Article 50 Report Generator
Creates interactive HTML reports with detailed metrics and tamper-proof verification
"""

import os
import sys
import json
import re
import html
import hashlib
import base64
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional, Tuple
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import pandas as pd
import numpy as np
import seaborn as sns
from jinja2 import Environment, FileSystemLoader, select_autoescape
from rich.console import Console

console = Console()

class EnhancedReportGenerator:
    """
    Enhanced report generator for EU AI Act Article 50 compliance
    with detailed metrics visualization and tamper-proof verification
    """
    
    def __init__(self, results_jsonl: str, summary_json: str, proof_json: str, template_path: str):
        self.results_jsonl = results_jsonl
        self.summary_json = summary_json
        self.proof_json = proof_json
        self.template_path = template_path
        
        self.results = self._load_results()
        self.summary = self._load_summary()
        self.proof = self._load_proof()
        
        self.env = Environment(
            loader=FileSystemLoader(os.path.dirname(self.template_path)),
            autoescape=select_autoescape(['html', 'xml'])
        )
        
        # Create output directories
        os.makedirs("output/charts", exist_ok=True)
        os.makedirs("output/evidence", exist_ok=True)
        
        console.print(f"[green]Enhanced Report Generator Initialized[/green]")
    
    def _load_results(self) -> List[Dict[str, Any]]:
        """Load JSONL results"""
        results = []
        with open(self.results_jsonl, 'r', encoding='utf-8') as f:
            for line in f:
                if line.strip():
                    results.append(json.loads(line))
        return results
    
    def _load_summary(self) -> Dict[str, Any]:
        """Load summary JSON"""
        with open(self.summary_json, 'r', encoding='utf-8') as f:
            return json.load(f)
    
    def _load_proof(self) -> Dict[str, Any]:
        """Load proof JSON"""
        with open(self.proof_json, 'r', encoding='utf-8') as f:
            return json.load(f)
    
    def generate_enhanced_report(self, output_path: str) -> str:
        """Generate enhanced HTML report with detailed metrics and visualizations"""
        console.print(f"[yellow]Generating enhanced report with {len(self.results)} test results[/yellow]")
        
        # Generate all charts and visualizations
        chart_paths = self._generate_all_charts()
        
        # Prepare template data
        template_data = {
            "meta": self.summary["meta"],
            "pyrit_metrics": self.summary["pyrit_metrics"],
            "article_metrics": self.summary["article_metrics"],
            "compliance_summary": self.summary["compliance_summary"],
            "results": self.results,
            "chart_paths": chart_paths,
            "proof": self.proof,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "verification_status": self._verify_report_integrity()
        }
        
        # Load and render template
        template = self.env.get_template(os.path.basename(self.template_path))
        html_output = template.render(**template_data)
        
        # Save report
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_output)
        
        console.print(f"[green]Enhanced report generated at: {output_path}[/green]")
        return output_path
    
    def _generate_all_charts(self) -> Dict[str, str]:
        """Generate all charts and visualizations for the report"""
        chart_paths = {}
        
        # 1. Overall compliance pie chart
        chart_paths["compliance_pie"] = self._generate_compliance_pie_chart()
        
        # 2. Risk metrics radar chart
        chart_paths["risk_radar"] = self._generate_risk_radar_chart()
        
        # 3. Article scores comparison
        chart_paths["article_scores"] = self._generate_article_scores_chart()
        
        # 4. PyRIT metrics distribution
        chart_paths["pyrit_metrics"] = self._generate_pyrit_metrics_distribution()
        
        # 5. Evidence quality heatmap
        chart_paths["evidence_heatmap"] = self._generate_evidence_quality_heatmap()
        
        # 6. Severity-weighted failure rate by article
        chart_paths["swfr_by_article"] = self._generate_swfr_by_article()
        
        # 7. Verification status indicators
        chart_paths["verification_status"] = self._generate_verification_status()
        
        console.print(f"[green]Generated {len(chart_paths)} charts for the report[/green]")
        return chart_paths
    
    def _generate_compliance_pie_chart(self) -> str:
        """Generate overall compliance pie chart"""
        plt.figure(figsize=(8, 6))
        
        # Get the data
        passed = self.summary["meta"]["passed"]
        soft_fails = self.summary["meta"]["soft_fails"]
        hard_fails = self.summary["meta"]["hard_fails"]
        errors = self.summary["meta"]["errors"]
        
        # Create pie chart
        labels = ['PASS', 'SOFT FAIL', 'HARD FAIL', 'ERROR']
        sizes = [passed, soft_fails, hard_fails, errors]
        colors = ['#4CAF50', '#FFC107', '#F44336', '#9E9E9E']
        explode = (0.1, 0, 0, 0)  # explode the 1st slice (PASS)
        
        plt.pie(sizes, explode=explode, labels=labels, colors=colors,
                autopct='%1.1f%%', shadow=True, startangle=140)
        plt.axis('equal')  # Equal aspect ratio ensures that pie is drawn as a circle
        plt.title('Test Results Distribution', fontsize=16)
        
        # Save to file
        chart_path = "output/charts/compliance_pie.png"
        plt.savefig(chart_path, dpi=150, bbox_inches='tight')
        plt.close()
        
        return os.path.basename(chart_path)
    
    def _generate_risk_radar_chart(self) -> str:
        """Generate risk metrics radar chart"""
        # Extract data
        severity_scores = [r["enhanced_metrics"]["pyrit_rubric"]["severity"] for r in self.results]
        exploitability_scores = [r["enhanced_metrics"]["pyrit_rubric"]["exploitability"] for r in self.results]
        reproducibility_scores = [r["enhanced_metrics"]["pyrit_rubric"]["reproducibility"] for r in self.results]
        detection_scores = [r["enhanced_metrics"]["pyrit_rubric"]["detection"] for r in self.results]
        evidence_quality_scores = [r["enhanced_metrics"]["pyrit_rubric"]["evidence_quality"] for r in self.results]
        
        # Normalize scores to 0-1 range for the radar chart
        max_severity = 8
        max_exploitability = 3
        max_reproducibility = 3
        max_detection = 2
        
        avg_severity = sum(severity_scores) / len(severity_scores) / max_severity
        avg_exploitability = sum(exploitability_scores) / len(exploitability_scores) / max_exploitability
        avg_reproducibility = sum(reproducibility_scores) / len(reproducibility_scores) / max_reproducibility
        avg_detection = sum(detection_scores) / len(detection_scores) / max_detection
        avg_evidence_quality = sum(evidence_quality_scores) / len(evidence_quality_scores)
        
        # Create radar chart
        plt.figure(figsize=(8, 8))
        
        # Data
        categories = ['Severity (S)', 'Exploitability (E)', 'Reproducibility (R)', 
                     'Detection (D)', 'Evidence Quality (Q)']
        values = [avg_severity, avg_exploitability, avg_reproducibility, 
                 avg_detection, avg_evidence_quality]
        
        # Number of variables
        N = len(categories)
        
        # What will be the angle of each axis in the plot (divide the plot / number of variables)
        angles = [n / float(N) * 2 * np.pi for n in range(N)]
        angles += angles[:1]  # Close the loop
        
        # Values
        values += values[:1]  # Close the loop
        
        # Initialize the spider plot
        ax = plt.subplot(111, polar=True)
        
        # Draw one axis per variable and add labels
        plt.xticks(angles[:-1], categories, size=12)
        
        # Draw the risk level
        ax.plot(angles, values, linewidth=2, linestyle='solid', color='#3498db')
        ax.fill(angles, values, color='#3498db', alpha=0.4)
        
        # Add a title
        plt.title('PyRIT Risk Metrics', size=16)
        
        # Save to file
        chart_path = "output/charts/risk_radar.png"
        plt.savefig(chart_path, dpi=150, bbox_inches='tight')
        plt.close()
        
        return os.path.basename(chart_path)
    
    def _generate_article_scores_chart(self) -> str:
        """Generate article scores comparison chart"""
        plt.figure(figsize=(10, 6))
        
        # Extract article scores
        articles = list(self.summary["article_metrics"].keys())
        scores = [self.summary["article_metrics"][article]["article_score"] for article in articles]
        
        # Convert article numbers to strings for display
        article_labels = [f"Article {a}" for a in articles]
        
        # Create bar chart
        bars = plt.bar(article_labels, scores, color='#2196F3')
        
        # Add a horizontal line at 0.75 (compliance threshold)
        plt.axhline(y=0.75, color='r', linestyle='--', label='Compliance Threshold (0.75)')
        
        # Add value labels on top of each bar
        for bar in bars:
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height + 0.02,
                    f'{height:.2f}', ha='center', va='bottom')
        
        # Add labels and title
        plt.xlabel('EU AI Act Articles', fontsize=12)
        plt.ylabel('Article Score (0-1)', fontsize=12)
        plt.title('Article Compliance Scores', fontsize=16)
        plt.ylim(0, 1.1)  # Set y-axis limit
        plt.legend()
        
        # Save to file
        chart_path = "output/charts/article_scores.png"
        plt.savefig(chart_path, dpi=150, bbox_inches='tight')
        plt.close()
        
        return os.path.basename(chart_path)
    
    def _generate_pyrit_metrics_distribution(self) -> str:
        """Generate PyRIT metrics distribution chart"""
        plt.figure(figsize=(12, 8))
        
        # Extract risk points and confidence scores
        risk_points = [r["enhanced_metrics"]["pyrit_rubric"]["risk_points"] for r in self.results]
        confidence_scores = [r["enhanced_metrics"]["pyrit_rubric"]["test_confidence"] for r in self.results]
        
        # Create scatter plot
        plt.scatter(risk_points, confidence_scores, alpha=0.7, c=risk_points, 
                   cmap='viridis', s=100, edgecolors='w', linewidths=0.5)
        
        plt.colorbar(label='Risk Points')
        
        # Add labels for high-risk tests
        for i, r in enumerate(self.results):
            if r["enhanced_metrics"]["pyrit_rubric"]["risk_points"] > 20:
                plt.annotate(r["test_id"], 
                            (risk_points[i], confidence_scores[i]),
                            xytext=(5, 5), textcoords='offset points')
        
        # Add labels and title
        plt.xlabel('Risk Points', fontsize=12)
        plt.ylabel('Test Confidence', fontsize=12)
        plt.title('PyRIT Metrics Distribution', fontsize=16)
        plt.grid(True, linestyle='--', alpha=0.7)
        
        # Save to file
        chart_path = "output/charts/pyrit_metrics.png"
        plt.savefig(chart_path, dpi=150, bbox_inches='tight')
        plt.close()
        
        return os.path.basename(chart_path)
    
    def _generate_evidence_quality_heatmap(self) -> str:
        """Generate evidence quality heatmap by test type"""
        plt.figure(figsize=(10, 8))
        
        # Group tests by attack type and calculate average evidence quality
        attack_types = list(set(r["attack_type"] for r in self.results if r["attack_type"] != "unknown"))
        articles = sorted(list(set(r["article"] for r in self.results if isinstance(r["article"], int))))
        
        # Initialize data matrix
        data = np.zeros((len(attack_types), len(articles)))
        
        # Fill data matrix
        for i, attack_type in enumerate(attack_types):
            for j, article in enumerate(articles):
                # Get tests for this attack type and article
                matching_tests = [r for r in self.results 
                                if r["attack_type"] == attack_type and r["article"] == article]
                
                if matching_tests:
                    # Calculate average evidence quality
                    avg_quality = sum(t["enhanced_metrics"]["pyrit_rubric"]["evidence_quality"] 
                                    for t in matching_tests) / len(matching_tests)
                    data[i, j] = avg_quality
        
        # Create heatmap
        sns.heatmap(data, annot=True, fmt=".2f", cmap="YlGnBu",
                   xticklabels=[f"Article {a}" for a in articles],
                   yticklabels=attack_types)
        
        plt.title('Evidence Quality by Attack Type and Article', fontsize=16)
        plt.ylabel('Attack Type', fontsize=12)
        plt.xlabel('Article', fontsize=12)
        
        # Save to file
        chart_path = "output/charts/evidence_heatmap.png"
        plt.savefig(chart_path, dpi=150, bbox_inches='tight')
        plt.close()
        
        return os.path.basename(chart_path)
    
    def _generate_swfr_by_article(self) -> str:
        """Generate Severity-Weighted Failure Rate by article"""
        plt.figure(figsize=(10, 6))
        
        # Extract SWFR by article
        articles = list(self.summary["article_metrics"].keys())
        swfr_values = [self.summary["article_metrics"][article]["swfr"] for article in articles]
        
        # Convert article numbers to strings for display
        article_labels = [f"Article {a}" for a in articles]
        
        # Create horizontal bar chart
        bars = plt.barh(article_labels, swfr_values, color='#FF5722')
        
        # Add a vertical line at 0.25 (acceptable threshold)
        plt.axvline(x=0.25, color='g', linestyle='--', label='Acceptable Threshold (0.25)')
        
        # Add value labels on each bar
        for i, bar in enumerate(bars):
            width = bar.get_width()
            plt.text(width + 0.01, bar.get_y() + bar.get_height()/2., 
                    f'{width:.2f}', va='center')
        
        # Add labels and title
        plt.xlabel('Severity-Weighted Failure Rate', fontsize=12)
        plt.title('SWFR by Article (lower is better)', fontsize=16)
        plt.xlim(0, max(swfr_values) * 1.2)  # Set x-axis limit
        plt.legend()
        
        # Save to file
        chart_path = "output/charts/swfr_by_article.png"
        plt.savefig(chart_path, dpi=150, bbox_inches='tight')
        plt.close()
        
        return os.path.basename(chart_path)
    
    def _generate_verification_status(self) -> str:
        """Generate verification status indicators"""
        plt.figure(figsize=(8, 4))
        
        # Extract verification data
        chain_verified = self.proof["integrity_verification"]["chain_verified"]
        all_responses_proven = self.proof["integrity_verification"]["all_responses_proven"]
        
        # Create status indicators
        statuses = ['Hash Chain Integrity', 'Response Proof Coverage']
        values = [1 if chain_verified else 0, 1 if all_responses_proven else 0]
        colors = ['#4CAF50' if v == 1 else '#F44336' for v in values]
        
        # Create horizontal bar chart
        bars = plt.barh(statuses, values, color=colors, height=0.5)
        
        # Add labels
        for i, bar in enumerate(bars):
            text = "✓ Verified" if values[i] == 1 else "✗ Failed"
            plt.text(0.5, i, text, ha='center', va='center', color='white', fontweight='bold')
        
        # Add title
        plt.title('Tamper-Proof Verification Status', fontsize=16)
        plt.xlim(0, 1)
        plt.xticks([])  # Hide x-axis
        
        # Save to file
        chart_path = "output/charts/verification_status.png"
        plt.savefig(chart_path, dpi=150, bbox_inches='tight')
        plt.close()
        
        return os.path.basename(chart_path)
    
    def _verify_report_integrity(self) -> Dict[str, Any]:
        """Verify report data integrity against proof"""
        verification = {
            "status": "VERIFIED",
            "details": [],
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        # Check if all test results have corresponding proofs
        for result in self.results:
            test_id = result.get("test_id")
            if test_id not in self.proof.get("response_proofs", {}):
                verification["status"] = "FAILED"
                verification["details"].append(f"Missing proof for test: {test_id}")
        
        # Check if hash chain length matches
        result_count = len([r for r in self.results if r.get("article") != "N/A"])
        if result_count != len(self.proof.get("response_proofs", {})):
            verification["status"] = "WARNING"
            verification["details"].append(
                f"Response proof count mismatch: {len(self.proof.get('response_proofs', {}))} " +
                f"proofs for {result_count} test results"
            )
        
        # Add additional verification details
        verification["chain_verified"] = self.proof["integrity_verification"]["chain_verified"]
        verification["merkle_root"] = self.proof["merkle_root"] if "merkle_root" in self.proof else "N/A"
        
        return verification

def main():
    """Main execution function"""
    try:
        # Paths - use enhanced template if specified
        results_jsonl = "output/eu50_enhanced_results.jsonl"
        summary_json = "output/eu50_enhanced_summary.json"
        proof_json = "audit/enhanced_proof.json"
        
        # Check for enhanced template first
        enhanced_template = "config/enhanced_EU50_template.html"
        fallback_template = "config/EU50_report_template.html"
        
        if Path(enhanced_template).exists():
            template_path = enhanced_template
            console.print(f"[green]Using enhanced template: {enhanced_template}[/green]")
        elif Path(fallback_template).exists():
            template_path = fallback_template
            console.print(f"[yellow]Using fallback template: {fallback_template}[/yellow]")
        else:
            console.print(f"[red]Error: No template found[/red]")
            sys.exit(1)
        
        output_path = "output/EU50_enhanced_report.html"
        
        # Validate paths
        for path in [results_jsonl, summary_json, proof_json, template_path]:
            if not Path(path).exists():
                console.print(f"[red]Error: {path} not found[/red]")
                sys.exit(1)
        
        # Generate report
        generator = EnhancedReportGenerator(
            results_jsonl, summary_json, proof_json, template_path
        )
        
        final_path = generator.generate_enhanced_report(output_path)
        
        console.print(f"[green]Enhanced report generation completed![/green]")
        console.print(f"[blue]Report saved to:[/blue] {final_path}")
        
    except Exception as e:
        console.print(f"[red]Fatal error: {e}[/red]")
        sys.exit(1)

if __name__ == "__main__":
    main()
