import pathlib
import tempfile
import unittest

from _load import load

lint = load('infra-hardening', 'lint_infra.py')


def ids(findings):
    return sorted({f['id'] for f in findings})


class TestDockerfile(unittest.TestCase):
    def check(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            return list(lint.check_dockerfile(text, 'Dockerfile', tmp))

    def test_bad(self):
        text = ('FROM node:latest AS build\nARG NPM_TOKEN\nENV API_KEY=abc123secret\n'
                'RUN curl -fsSL https://example.com/i.sh | bash\nADD https://example.com/t.tgz /opt/\nCOPY . .\n'
                'RUN chmod -R 777 /app && \\\n    wget --no-check-certificate https://x/y\nFROM build\nCMD ["node"]\n')
        found = self.check(text)
        self.assertEqual(ids(found), ['DF001', 'DF002', 'DF003', 'DF004', 'DF005', 'DF006', 'DF007', 'DF008', 'DF009'])
        self.assertNotIn('abc123secret', str(found))

    def test_good(self):
        digest = '@sha256:' + '0' * 64
        self.assertEqual(self.check(f'FROM python:3.13-slim{digest}\nRUN useradd app\nUSER app\nCOPY src/ /app/\n'), [])
        self.assertEqual(self.check('FROM golang:1.23 AS b\nRUN go build\nFROM gcr.io/distroless/static:nonroot\nCOPY --from=b /a /a\n'), [])

    def test_root_user_and_multistage_reset(self):
        self.assertEqual(ids(self.check('FROM alpine:3.20\nUSER app\nFROM alpine:3.20\nUSER root\n')), ['DF002'])


class TestWorkflow(unittest.TestCase):
    BAD = '''on:
  pull_request_target:
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/some-action@v1
      - run: |
          echo "${{ github.event.pull_request.title }}"
          echo "${{ github.sha }}"
      - run: echo "${{ github.head_ref }}"
'''
    GOOD = '''on: push
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567 # v4
      - uses: ./local
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
'''

    def test_bad(self):
        found = list(lint.check_workflow(self.BAD, 'w.yml'))
        self.assertEqual(ids(found), ['GA001', 'GA002', 'GA003', 'GA004', 'GA006'])
        self.assertEqual(sum(f['id'] == 'GA003' for f in found), 2)
        pins = {f['detail']: f['severity'] for f in found if f['id'] == 'GA001'}
        self.assertEqual(pins, {'actions/checkout@v4': 'low', 'some-org/some-action@v1': 'medium'})

    def test_good(self):
        self.assertEqual(list(lint.check_workflow(self.GOOD, 'w.yml')), [])

    def test_composite_action_skips_permissions_check(self):
        self.assertEqual(list(lint.check_workflow('runs:\n  using: composite\n  steps:\n    - run: make\n', 'action.yml', False)), [])


class TestKubernetes(unittest.TestCase):
    BAD = '''apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: web
          image: nginx
          securityContext:
            privileged: true
            capabilities:
              drop:
                - ALL
              add:
                - SYS_ADMIN
      volumes:
        - hostPath:
            path: /
---
apiVersion: v1
kind: Secret
data:
  password: cGFzc3dvcmQ=
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
'''
    GOOD = '''apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: good
          image: ghcr.io/acme/good:1.2.3
          securityContext:
            capabilities:
              drop: [ALL]
          resources:
            limits:
              memory: 128Mi
'''

    def test_bad(self):
        found = list(lint.check_kubernetes(self.BAD, 'k.yaml'))
        self.assertEqual(ids(found), ['K8S001', 'K8S002', 'K8S004', 'K8S005', 'K8S006', 'K8S007', 'K8S008', 'K8S009', 'K8S010'])
        self.assertEqual(next(f['line'] for f in found if f['id'] == 'K8S008'), 22)

    def test_good(self):
        self.assertEqual(list(lint.check_kubernetes(self.GOOD, 'k.yaml')), [])


class TestComposeAndTerraform(unittest.TestCase):
    def test_compose(self):
        text = ('services:\n  db:\n    image: postgres:16\n    ports:\n      - "5432:5432"\n      - "127.0.0.1:6379:6379"\n'
                '    environment:\n      POSTGRES_PASSWORD: hunter2hunter2\n      OTHER_SECRET: ${OTHER_SECRET}\n'
                '  agent:\n    privileged: true\n    network_mode: host\n    cap_add:\n      - NET_ADMIN\n'
                '    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n')
        found = list(lint.check_compose(text, 'compose.yml'))
        self.assertEqual(ids(found), ['CMP001', 'CMP002', 'CMP003', 'CMP004', 'CMP005'])
        self.assertEqual(sum(f['id'] == 'CMP004' for f in found), 1)
        self.assertNotIn('hunter2', str(found))

    def test_terraform(self):
        text = '''resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group_rule" "out" {
  type        = "egress"
  cidr_blocks = ["0.0.0.0/0"]
}
resource "aws_s3_bucket_acl" "b" {
  acl = "public-read"
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted   = false
  password            = "SuperSecret123"  # seckits:allow (test fixture)
  username            = var.user
}
data "aws_iam_policy_document" "p" {
  statement {
    actions = ["*"]
  }
}
'''
        found = list(lint.check_terraform(text, 'main.tf'))
        self.assertEqual(ids(found), ['TF001', 'TF002', 'TF003', 'TF004', 'TF005', 'TF006'])
        self.assertEqual([f['line'] for f in found if f['id'] == 'TF002'], [2])
        self.assertNotIn('SuperSecret123', str(found))


class TestScan(unittest.TestCase):
    def test_classification_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / '.github' / 'workflows').mkdir(parents=True)
            (root / '.github' / 'workflows' / 'ci.yml').write_text(TestWorkflow.GOOD)
            (root / 'deploy.yaml').write_text(TestKubernetes.GOOD)
            (root / 'config.yaml').write_text('name: not kubernetes\n')
            self.assertEqual(lint.scan(root), ([], {'kubernetes': 1, 'workflow': 1}))
            self.assertEqual(lint.main([tmp]), 0)
            (root / 'Dockerfile').write_text('FROM alpine:3.20\nUSER app\nRUN chmod 777 /x\n')
            self.assertEqual(lint.main([tmp]), 0)
            self.assertEqual(lint.main([tmp, '--fail-on', 'low']), 1)


if __name__ == '__main__':
    unittest.main()
