# Deliberately too generous. Do not copy.

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

variable "repository" {
  default = "example-shop/storefront"
}

variable "cluster_oidc_issuer" {
  default = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"
}

# 1. The role the workflow uses. Every event of the repository may become it.
data "aws_iam_policy_document" "deploy_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.repository}:*"]
    }
  }
}

resource "aws_iam_role" "deploy" {
  name               = "shop-deploy"
  assume_role_policy = data.aws_iam_policy_document.deploy_trust.json
}

# 2. The cluster accepts that role as the group shop-deployers.
resource "aws_eks_access_entry" "deploy" {
  cluster_name      = "shop"
  principal_arn     = aws_iam_role.deploy.arn
  kubernetes_groups = ["shop-deployers"]
}

# 3. The role of the in-cluster provisioner. It administers the AWS account.
resource "aws_iam_role" "provisioner" {
  name = "shop-provisioner"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/${var.cluster_oidc_issuer}" }
      Condition = {
        StringEquals = {
          "${var.cluster_oidc_issuer}:sub" = "system:serviceaccount:platform:provisioner"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "provisioner_admin" {
  role       = aws_iam_role.provisioner.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
