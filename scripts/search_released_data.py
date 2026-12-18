"""Searches the public places where Amazon could have released CTF-Dojo or Cyber-Zero
trajectories or training data, and prints what each place holds.

Needs the GitHub CLI (`gh`) and network. Usage: python -I scripts/search_released_data.py
"""

import json
import subprocess
import urllib.parse
import urllib.request

REPOSITORIES = ["amazon-science/CTF-Dojo", "amazon-science/Cyber-Zero"]
PAPERS = ["2508.18370", "2508.00910"]
# terryyz and ZW are the Hugging Face accounts that the paper pages link to the authors.
HUB_AUTHORS = ["amazon", "AmazonScience", "amazon-science", "aws", "terryyz", "ZW"]
HUB_SEARCHES = ["ctf-dojo", "ctf_dojo", "ctfdojo", "cyber-zero", "cyber_zero", "cyberzero"]
RELEVANT = ("ctf", "cyber", "dojo", "enigma", "traj", "pwn")


def hub(kind: str, **query) -> list[dict]:
    url = f"https://huggingface.co/api/{kind}?" + urllib.parse.urlencode({**query, "limit": 1000})
    with urllib.request.urlopen(url, timeout=60) as response:
        return json.load(response)


def gh(path: str) -> list | dict:
    return json.loads(subprocess.run(["gh", "api", path], capture_output=True, text=True, check=True).stdout)


def main() -> None:
    for kind in ("datasets", "models"):
        for author in HUB_AUTHORS:
            items = hub(kind, author=author)
            hits = [item["id"] for item in items if any(word in item["id"].lower() for word in RELEVANT)]
            print(f"hub {kind} author={author}: {len(items)} public, relevant: {hits}")
        for term in HUB_SEARCHES:
            print(f"hub {kind} search={term}: {[item['id'] for item in hub(kind, search=term)]}")
        for paper in PAPERS:
            print(f"hub {kind} linked to arXiv {paper}: {[item['id'] for item in hub(kind, filter=f'arxiv:{paper}')]}")
    for repository in REPOSITORIES:
        releases = gh(f"repos/{repository}/releases")
        branches = [branch["name"] for branch in gh(f"repos/{repository}/branches?per_page=100")]
        issues = gh(f"repos/{repository}/issues?state=all&per_page=100")
        print(f"{repository}: releases {[release['tag_name'] for release in releases]}, "
              f"branches other than dependabot {[name for name in branches if not name.startswith('dependabot')]}")
        for issue in issues:
            if "pull_request" not in issue and any(word in issue["title"].lower() for word in ("release", "trajector", "dataset", "artifact")):
                print(f"  issue #{issue['number']} ({issue['state']}, {issue['comments']} comments): {issue['title']}")


if __name__ == "__main__":
    main()
