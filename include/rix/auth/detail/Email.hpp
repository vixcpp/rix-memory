/**
 *
 *  @file Email.hpp
 *  @author Gaspard Kirira
 *
 *  Copyright 2026, Gaspard Kirira.
 *  All rights reserved.
 *  https://github.com/rixcpp/auth
 *
 *  Use of this source code is governed by a MIT license
 *  that can be found in the License file.
 *
 *  Rix
 *
 */

#ifndef RIXCPP_AUTH_INCLUDE_RIX_AUTH_DETAIL_EMAIL_HPP_INCLUDED
#define RIXCPP_AUTH_INCLUDE_RIX_AUTH_DETAIL_EMAIL_HPP_INCLUDED

#include <cctype>
#include <string>
#include <string_view>

namespace rixlib::auth::detail
{
  /**
   * @brief Normalize an email before validation, lookup, or persistence.
   *
   * The current policy is intentionally conservative and generic:
   * leading/trailing ASCII whitespace is removed and the full address is
   * lower-cased. Provider-specific rules such as Gmail dots or plus aliases
   * are deliberately not applied by rix/auth.
   */
  [[nodiscard]] inline std::string normalize_email(std::string_view email)
  {
    std::size_t first = 0;
    std::size_t last = email.size();

    while (first < last &&
           std::isspace(static_cast<unsigned char>(email[first])) != 0)
    {
      ++first;
    }

    while (last > first &&
           std::isspace(static_cast<unsigned char>(email[last - 1])) != 0)
    {
      --last;
    }

    std::string normalized;
    normalized.reserve(last - first);

    for (std::size_t i = first; i < last; ++i)
    {
      normalized.push_back(
          static_cast<char>(
              std::tolower(static_cast<unsigned char>(email[i]))));
    }

    return normalized;
  }
} // namespace rixlib::auth::detail

#endif // RIXCPP_AUTH_INCLUDE_RIX_AUTH_DETAIL_EMAIL_HPP_INCLUDED
