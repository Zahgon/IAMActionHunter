import boto3
from botocore.config import Config
from botocore.exceptions import NoCredentialsError
import os
import json
from concurrent.futures import ThreadPoolExecutor

from IAMActionHunter.lib.statement_parser import enumerate_actions_resources_for_statements


def get_all_iam_policies(target_aws_profile):
    """
    Get all IAM policies for roles and users for the specified AWS profile
    Args: target_aws_profile (str): AWS profile to use for authentication
    Returns: None
    """

    def ensure_list(item):
        """
        Ensure that the item is a list
        Args: item (object): item to check
        returns: list: item as a list
        """
        if isinstance(item, list):
            return item
        else:
            return [item]

    def get_role_policies(role):
        pass

    def get_user_policies(user):
        pass

    if target_aws_profile:
        session = boto3.Session(profile_name=target_aws_profile)
    else:
        session = boto3.Session()

    # Create IAM client
    config = Config(retries=dict(max_attempts=10))
    iam = session.client("iam", config=config)

    # Get AWS account number
    sts = session.client("sts")
    try:
        account_id = sts.get_caller_identity().get("Account")
    except NoCredentialsError:
        print("No valid AWS credentials found. Please configure your AWS credentials.")
        return

    print(f"Downloading IAM policies for account {account_id}...")

    # Create the output directory using the account number
    roles_output_dir = f"actionhunter_output/{account_id}/roles"
    users_output_dir = f"actionhunter_output/{account_id}/users"
    os.makedirs(roles_output_dir, exist_ok=True)
    os.makedirs(users_output_dir, exist_ok=True)

    # Paginate through all roles
    roles = []
    marker = None
    while True:
        if marker:
            response = iam.list_roles(Marker=marker)
        else:
            response = iam.list_roles()
        roles.extend(response["Roles"])
        if response["IsTruncated"]:
            marker = response["Marker"]
        else:
            break

    # Paginate through all users
    users = []
    marker = None
    while True:
        if marker:
            response = iam.list_users(Marker=marker)
        else:
            response = iam.list_users()
        users.extend(response["Users"])
        if response["IsTruncated"]:
            marker = response["Marker"]
        else:
            break

    with ThreadPoolExecutor(max_workers=10) as executor:
        # Save policies for all roles
        for role in roles:
            executor.submit(get_role_policies, role)

        # Save policies for all users
        for user in users:
            executor.submit(get_user_policies, user)

    print(f"Finished downloading IAM policies for account {account_id}.")
    print(f"Processing files for {account_id}...")
