1. A developer opens a pull request; push protection blocks known secret formats, and CI scans the history with read-only access and no cloud credentials.
2. Branch protection needs a code-owner review and green checks before the merge to `main`.
3. The deploy job waits for a `production` environment approval, then gets a 15-minute AWS role through OIDC that can only push `orders-api`.
4. An image with a critical scan finding stops the job before any tag is bumped.
5. Argo CD (project `orders`) syncs staging by itself; production changes only when a lead reads the diff and syncs.
