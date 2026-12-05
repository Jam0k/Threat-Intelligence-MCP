# ChatGPT plugin package

The package uploaded at platform.openai.com → Plugins → ThreatCluster → "Upload new version" (metadata, test cases, onboarding skill, icons). Tools are not part of it: OpenAI scans https://threatcluster.io/mcp and reviews tool changes separately (MCPs tab → Rescan).

To release: bump `version` in `plugin.json`, then `cd listings/chatgpt-plugin && zip -r ../threatcluster-X.Y.Z.zip plugin.json mcp.json assets skills` and upload. Do not mention plans or pricing in `longDescription` (the metadata check flags it).
