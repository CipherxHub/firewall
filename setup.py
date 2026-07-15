from setuptools import setup, find_packages

setup(
    name="personal-firewall",
    version="1.0.0",
    author="Personal Firewall Team",
    author_email="firewall@example.com",
    description="A Python-based personal firewall for Linux",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/personal-firewall",
    packages=find_packages(),
    include_package_data=True,
    package_data={
        '': ['config/*.json', 'config/*.conf'],
    },
    install_requires=[
        'scapy>=2.5.0',
        'netfilterqueue>=1.1.0',
        'click>=8.0.0',
        'colorama>=0.4.6',
    ],
    entry_points={
        'console_scripts': [
            'firewall=src.cli:main',
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: POSIX :: Linux",
        "Topic :: System :: Networking :: Firewalls",
        "Topic :: Security",
    ],
    python_requires='>=3.6',
)
