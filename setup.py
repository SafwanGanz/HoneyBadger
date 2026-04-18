from setuptools import find_packages, setup

setup(
    name="honeybadger",
    version="0.1.0",
    description="Detect likely web honeypots with layered checks",
    packages=find_packages(),
    include_package_data=True,
    install_requires=["requests>=2.31.0", "tqdm>=4.66.0", "colorama>=0.4.6"],
    python_requires=">=3.9",
)
