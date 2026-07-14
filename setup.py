import os

from setuptools import setup, find_packages

here = os.path.abspath(os.path.dirname(__file__))
README = open(os.path.join(here, 'README.md')).read()
CHANGES = open(os.path.join(here, 'CHANGES.md')).read()

setup(name='cryptacular',
      version='2.0.0',
      description='Drop-in modern replacement for the cryptacular '
                  'password-hashing library (PyCA bcrypt + hashlib backends)',
      long_description=README + '\n\n' + CHANGES,
      long_description_content_type='text/markdown',
      classifiers=[
        "Programming Language :: Python",
        "Programming Language :: Python :: 3.6",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security :: Cryptography",
        "License :: OSI Approved :: MIT License",
        ],
      author='Daniel Holth (original cryptacular API)',
      maintainer='Michaël Launay (Logikascium)',
      url='https://github.com/michaellaunay/cryptacular/',
      project_urls={
          'Source': 'https://github.com/michaellaunay/cryptacular',
          'Tracker': 'https://github.com/michaellaunay/cryptacular/issues',
          'Historical upstream': 'https://bitbucket.org/dholth/cryptacular',
      },
      keywords='password bcrypt pbkdf2 cryptacular substanced',
      license='MIT',
      packages=find_packages(),
      include_package_data=True,
      package_data={'cryptacular': ['parity_vectors.json']},
      zip_safe=False,
      python_requires='>=3.6',
      install_requires=['bcrypt'],
      test_suite='cryptacular',
      )
